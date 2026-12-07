use super::peer::DatagramPeer;
use std::sync::{
    Arc, Weak,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::mpsc::{self, Receiver, Sender};
use tokio::task::JoinSet;

use crate::packet::ZCPacket;
use crate::peers::{PeerPacketFilter, PeerPacketFilterResult};

use super::cidr_table::ProxyCidrTable;
use super::traits::{UdpProxyResponseSink, UdpProxyRuntime};
use super::udp_proxy_engine::{UdpNatEntryId, UdpProxyAction, UdpProxyEngine, UdpProxyPeerContext};

pub struct UdpProxyService<P: DatagramPeer, R: UdpProxyRuntime + 'static> {
    packets: Arc<P>,
    runtime: Arc<R>,
    engine: Arc<UdpProxyEngine>,
    response_tx: Sender<ZCPacket>,
    response_rx: parking_lot::Mutex<Option<Receiver<ZCPacket>>>,
    pipeline_guard: parking_lot::Mutex<Option<P::Registration>>,
    tasks: parking_lot::Mutex<JoinSet<()>>,
    started: AtomicBool,
}

impl<P: DatagramPeer, R: UdpProxyRuntime + 'static> UdpProxyService<P, R> {
    pub fn new(
        packets: Arc<P>,
        runtime: Arc<R>,
        cidr_table: Arc<ProxyCidrTable>,
        fragment_timeout: Duration,
    ) -> Arc<Self> {
        let (response_tx, response_rx) = mpsc::channel(1024);
        Arc::new(Self {
            packets,
            runtime,
            engine: Arc::new(UdpProxyEngine::new(cidr_table, fragment_timeout)),
            response_tx,
            response_rx: parking_lot::Mutex::new(Some(response_rx)),
            pipeline_guard: parking_lot::Mutex::new(None),
            tasks: parking_lot::Mutex::new(JoinSet::new()),
            started: AtomicBool::new(false),
        })
    }

    pub fn start(self: &Arc<Self>) {
        if self.started.swap(true, Ordering::AcqRel) {
            return;
        }

        let guard = self
            .packets
            .register_peer_filter(Arc::new(UdpProxyServiceFilter {
                service: Arc::downgrade(self),
            }));
        self.pipeline_guard.lock().replace(guard);

        if let Some(mut response_rx) = self.response_rx.lock().take() {
            let service = Arc::downgrade(self);
            self.tasks.lock().spawn(async move {
                while let Some(mut packet) = response_rx.recv().await {
                    let Some(service) = service.upgrade() else {
                        break;
                    };
                    let latency_first = service.runtime.proxy_runtime_snapshot().latency_first;
                    let Some(hdr) = packet.mut_peer_manager_header() else {
                        continue;
                    };
                    hdr.set_latency_first(latency_first);
                    let dst_peer_id = hdr.to_peer_id.into();
                    tracing::trace!(?packet, ?dst_peer_id, "udp nat packet response send");
                    if let Err(err) = service
                        .packets
                        .send_msg_for_proxy(packet, dst_peer_id)
                        .await
                    {
                        tracing::error!(?err, "send udp proxy response to peer failed");
                    }
                }
            });
        }

        let service = Arc::downgrade(self);
        self.tasks.lock().spawn(async move {
            loop {
                crate::foundation::time::sleep(Duration::from_secs(15)).await;
                let Some(service) = service.upgrade() else {
                    break;
                };
                for entry_id in service.engine.remove_expired_entries() {
                    service.runtime.close_udp_socket(entry_id);
                }
                service.engine.maintain_capacity();
                service.runtime.maintain_socket_capacity();
            }
        });

        let service = Arc::downgrade(self);
        self.tasks.lock().spawn(async move {
            loop {
                crate::foundation::time::sleep(Duration::from_secs(1)).await;
                let Some(service) = service.upgrade() else {
                    break;
                };
                service.engine.remove_expired_fragments();
            }
        });
    }

    pub fn stop(&self) {
        if !self.started.swap(false, Ordering::AcqRel) {
            return;
        }
        drop(self.pipeline_guard.lock().take());
        self.tasks.lock().abort_all();
        for entry_id in self.engine.entry_ids() {
            self.engine.remove_entry(entry_id);
            self.runtime.close_udp_socket(entry_id);
        }
    }

    async fn handle_peer_packet(self: Arc<Self>, packet: ZCPacket) -> Option<ZCPacket> {
        let snapshot = self.runtime.proxy_runtime_snapshot();
        let action = self.engine.handle_peer_packet(
            packet,
            UdpProxyPeerContext {
                virtual_ipv4: snapshot.virtual_ipv4,
                enable_exit_node: snapshot.enable_exit_node,
                no_tun: snapshot.no_tun,
            },
            self.runtime.as_ref(),
        );

        let (entry_id, dst, payload) = match action {
            UdpProxyAction::Pass(packet) => return Some(packet),
            UdpProxyAction::Drop => return None,
            UdpProxyAction::ForwardToSocket {
                entry_id,
                dst,
                payload,
            } => (entry_id, dst, payload),
        };

        let sink: Arc<dyn UdpProxyResponseSink> = self.clone();
        if let Err(err) = self
            .runtime
            .send_udp_to_socket(entry_id, dst, payload, Arc::downgrade(&sink))
            .await
        {
            tracing::error!(?err, ?entry_id, "udp proxy runtime send failed");
            self.engine.remove_entry(entry_id);
            self.runtime.close_udp_socket(entry_id);
        }

        None
    }
}

impl<P: DatagramPeer, R: UdpProxyRuntime + 'static> Drop for UdpProxyService<P, R> {
    fn drop(&mut self) {
        self.stop();
    }
}

#[async_trait::async_trait]
impl<P: DatagramPeer, R: UdpProxyRuntime + 'static> UdpProxyResponseSink for UdpProxyService<P, R> {
    async fn handle_socket_response(
        &self,
        entry_id: UdpNatEntryId,
        src: std::net::SocketAddr,
        payload: Bytes,
    ) {
        let packets = match self.engine.handle_socket_response(
            entry_id,
            src,
            payload.as_ref(),
            self.runtime.udp_response_ipv4_mtu(),
        ) {
            Ok(packets) => packets,
            Err(err) => {
                tracing::error!(?err, ?entry_id, "compose udp response packet failed");
                self.engine.remove_entry(entry_id);
                self.runtime.close_udp_socket(entry_id);
                return;
            }
        };

        // 多分片响应原子预留全部槽位，采用全入队或全丢弃，避免并发竞态导致残缺分片消耗 WAN 带宽。
        let mut valid_packets = Vec::with_capacity(packets.len());
        for packet in packets {
            if packet.peer_manager_header().is_some() {
                valid_packets.push(packet);
            }
        }
        if valid_packets.is_empty() {
            return;
        }

        if valid_packets.len() > 1 {
            let mut permits = Vec::with_capacity(valid_packets.len());
            for _ in 0..valid_packets.len() {
                match self.response_tx.try_reserve() {
                    Ok(permit) => permits.push(permit),
                    Err(_) => {
                        tracing::debug!(
                            ?entry_id,
                            fragments = valid_packets.len(),
                            reserved = permits.len(),
                            "dropping fragmented udp proxy response on saturated channel"
                        );
                        return;
                    }
                }
            }
            for (permit, packet) in permits.into_iter().zip(valid_packets) {
                if let Some(hdr) = packet.peer_manager_header() {
                    let dst_peer_id: crate::config::PeerId = hdr.to_peer_id.into();
                    tracing::trace!(?packet, ?dst_peer_id, "udp nat packet response queued");
                }
                permit.send(packet);
            }
            return;
        }

        let packet = valid_packets
            .into_iter()
            .next()
            .expect("single packet verified non-empty");
        let dst_peer_id: crate::config::PeerId = packet
            .peer_manager_header()
            .expect("header verified before queue")
            .to_peer_id
            .into();
        tracing::trace!(?packet, ?dst_peer_id, "udp nat packet response queued");
        if let Err(err) = self.response_tx.try_send(packet) {
            tracing::error!(?err, ?dst_peer_id, "queue udp proxy response failed");
        }
    }
}

struct UdpProxyServiceFilter<P: DatagramPeer, R: UdpProxyRuntime + 'static> {
    service: Weak<UdpProxyService<P, R>>,
}

#[async_trait::async_trait]
impl<P: DatagramPeer, R: UdpProxyRuntime + 'static> PeerPacketFilter
    for UdpProxyServiceFilter<P, R>
{
    fn sync_mode(&self) -> crate::peers::FilterSyncMode {
        crate::peers::FilterSyncMode::SkipCheck
    }

    fn should_skip_peer_packet(&self, packet: &ZCPacket) -> bool {
        super::should_skip_ipv4_proxy_packet(packet, 17)
    }

    async fn try_process_packet_from_peer(&self, packet: ZCPacket) -> PeerPacketFilterResult {
        let Some(service) = self.service.upgrade() else {
            return PeerPacketFilterResult::Pass(packet);
        };
        service.handle_peer_packet(packet).await.into()
    }
}
