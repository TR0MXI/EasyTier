use parking_lot::Mutex;
use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use bytes::Bytes;
use dashmap::DashMap;
use futures::{StreamExt, TryStreamExt};
use prost::Message;
use tokio::{sync::Semaphore, task::JoinSet};

use crate::{
    config::PeerId,
    foundation::{
        small_map_shard_amount,
        stats::{ArcRpcMetrics, RpcMetricLabels, RpcMetricsProvider},
        task::reap_joinset_background,
    },
    proto::{
        common::{self, RpcCompressionInfo, RpcPacket, RpcRequest, RpcResponse, TunnelInfo},
        rpc_types::error::Result,
    },
    rpc::packet::BuildRpcPacketArgs,
    tunnel::{
        Tunnel, ZCPacketStream,
        mpsc::{MpscTunnel, MpscTunnelSender},
        ring::create_ring_tunnel_pair,
    },
};

use super::{
    Transport,
    dispatch::dispatch_request,
    packet::{
        FastPathPacket, PacketMerger, accepted_compression_algo, compress_packet, decode_rpc_body,
        try_build_rpc_packet,
    },
    service_registry::ServiceRegistry,
};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PacketMergerKey {
    from_peer_id: crate::config::PeerId,
    transaction_id: i64,
}

const MAX_SERVER_MERGERS: usize = 256;
const MAX_SERVER_MERGER_TOTAL_BYTES: usize = 16 * 1024 * 1024;
const MAX_INFLIGHT_SERVER_HANDLERS: usize = 512;

/// 分派节点 RPC 请求并发送响应的服务端。
pub struct Server {
    registry: Arc<ServiceRegistry>,
    mpsc: Mutex<Option<MpscTunnel<Box<dyn Tunnel>>>>,
    transport: Mutex<Transport>,
    tasks: Arc<Mutex<JoinSet<()>>>,
    handler_tasks: Arc<Mutex<JoinSet<()>>>,
    handler_permits: Arc<Semaphore>,
    stopped: Arc<AtomicBool>,
    packet_mergers: Arc<DashMap<PacketMergerKey, PacketMerger>>,
    packet_merger_bytes: Arc<AtomicUsize>,
    metrics: Option<ArcRpcMetrics>,
}

impl Default for Server {
    fn default() -> Self {
        Self::new()
    }
}

impl Server {
    /// 使用默认注册表创建服务端。
    pub fn new() -> Self {
        Server::new_with_registry(Arc::new(ServiceRegistry::new()))
    }

    /// 使用给定注册表创建服务端。
    pub fn new_with_registry(registry: Arc<ServiceRegistry>) -> Self {
        let (ring_a, ring_b) = create_ring_tunnel_pair();

        Self {
            registry,
            mpsc: Mutex::new(Some(MpscTunnel::new(ring_a, None))),
            transport: Mutex::new(MpscTunnel::new(ring_b, None)),
            tasks: Arc::new(Mutex::new(JoinSet::new())),
            handler_tasks: Arc::new(Mutex::new(JoinSet::new())),
            handler_permits: Arc::new(Semaphore::new(MAX_INFLIGHT_SERVER_HANDLERS)),
            stopped: Arc::new(AtomicBool::new(false)),
            packet_mergers: Arc::new(DashMap::with_shard_amount(small_map_shard_amount())),
            packet_merger_bytes: Arc::new(AtomicUsize::new(0)),
            metrics: None,
        }
    }

    /// 关联服务注册表和实例统计管理器。
    pub fn new_with_registry_and_stats_manager<T>(
        registry: Arc<ServiceRegistry>,
        stats_manager: T,
    ) -> Self
    where
        T: RpcMetricsProvider,
    {
        let mut server = Self::new_with_registry(registry);
        server.metrics = stats_manager.into_rpc_metrics();
        server
    }

    /// 关联服务注册表和自定义指标接收器。
    pub fn new_with_registry_and_metrics(
        registry: Arc<ServiceRegistry>,
        metrics: ArcRpcMetrics,
    ) -> Self {
        let mut server = Self::new_with_registry(registry);
        server.metrics = Some(metrics);
        server
    }

    /// 取得服务方法注册表。
    pub fn registry(&self) -> &ServiceRegistry {
        &self.registry
    }

    /// 取得接收传输包的入口。
    pub fn get_transport_sink(&self) -> MpscTunnelSender {
        self.transport.lock().get_sink()
    }

    /// 取得服务端待发送的响应包流。
    pub fn get_transport_stream(&self) -> Pin<Box<dyn ZCPacketStream>> {
        self.transport.lock().get_stream()
    }

    /// 启动服务端的请求处理循环。
    pub fn run(&self) {
        self.run_with_tunnel_info(None);
    }

    pub(crate) fn run_with_tunnel_info(&self, tunnel_info: Option<TunnelInfo>) {
        self.stopped.store(false, Ordering::Relaxed);
        let handler_tasks = self.handler_tasks.clone();
        self.tasks.lock().spawn(reap_joinset_background(
            Arc::downgrade(&handler_tasks),
            "rpc server handlers",
        ));

        let mpsc = self.mpsc.lock().take().unwrap();

        let packet_merges = self.packet_mergers.clone();
        let packet_merger_bytes = self.packet_merger_bytes.clone();
        let reg = self.registry.clone();
        let tunnel_info = tunnel_info.or_else(|| mpsc.tunnel_info());
        let metrics = self.metrics.clone();
        let handler_tasks_weak = Arc::downgrade(&handler_tasks);
        let handler_permits = self.handler_permits.clone();
        let stopped = self.stopped.clone();
        self.tasks.lock().spawn(async move {
            let mut mpsc = mpsc;
            let mut rx = mpsc
                .get_stream()
                .map_ok(|packet| {
                    futures::stream::iter(
                        packet.into_batch().map(Ok::<_, crate::tunnel::TunnelError>),
                    )
                })
                .try_flatten();

            while let Some(packet) = rx.next().await {
                let packet = match packet {
                    Err(err) => {
                        tracing::error!(?err, "Failed to receive packet");
                        continue;
                    }
                    Ok(packet) => packet,
                };
                let outer_header = packet
                    .peer_manager_header()
                    .map(|hdr| (hdr.from_peer_id.get(), hdr.to_peer_id.get()));
                let packet = match common::RpcPacket::decode(packet.payload()) {
                    Err(err) => {
                        tracing::error!(?err, "Failed to decode packet");
                        continue;
                    }
                    Ok(packet) => packet,
                };

                if let Some((outer_from, outer_to)) = outer_header
                    && (packet.from_peer != outer_from || packet.to_peer != outer_to)
                {
                    tracing::warn!(
                        outer_from,
                        outer_to,
                        rpc_from = packet.from_peer,
                        rpc_to = packet.to_peer,
                        transaction_id = packet.transaction_id,
                        "dropping RPC request with mismatched outer peer header"
                    );
                    continue;
                }
                let authenticated_from_peer = outer_header.map(|(outer_from, _)| outer_from);

                if !packet.is_request {
                    tracing::warn!(
                        transaction_id = packet.transaction_id,
                        "Received non-request packet"
                    );
                    continue;
                }

                let merged_packet = match PacketMerger::try_fast_path(packet) {
                    FastPathPacket::Ready(single_packet) => Ok(Some(single_packet)),
                    FastPathPacket::MissingDescriptor(malformed) => {
                        tracing::error!(
                            transaction_id = malformed.transaction_id,
                            "received single-piece RPC packet without descriptor"
                        );
                        continue;
                    }
                    FastPathPacket::Fragment(packet) => {
                        let key = PacketMergerKey {
                            from_peer_id: packet.from_peer,
                            transaction_id: packet.transaction_id,
                        };
                        tracing::trace!(
                            ?key,
                            piece_idx = packet.piece_idx,
                            "Received fragmented request packet"
                        );

                        let exists = packet_merges.contains_key(&key);
                        if !exists && packet_merges.len() >= MAX_SERVER_MERGERS {
                            tracing::warn!(
                                ?key,
                                limit = MAX_SERVER_MERGERS,
                                "dropping RPC fragment because merger table is full"
                            );
                            continue;
                        }
                        if packet_merger_bytes
                            .load(Ordering::Relaxed)
                            .saturating_add(packet.body.len())
                            > MAX_SERVER_MERGER_TOTAL_BYTES
                        {
                            tracing::warn!(
                                ?key,
                                limit = MAX_SERVER_MERGER_TOTAL_BYTES,
                                "dropping RPC fragment because merger memory budget is full"
                            );
                            continue;
                        }

                        let (ret, byte_delta) = {
                            let mut entry = packet_merges.entry(key.clone()).or_default();
                            let before = entry.buffered_bytes();
                            let ret = entry.feed(packet);
                            let after = entry.buffered_bytes();
                            (ret, after as isize - before as isize)
                        };
                        if byte_delta >= 0 {
                            packet_merger_bytes.fetch_add(byte_delta as usize, Ordering::Relaxed);
                        } else {
                            packet_merger_bytes
                                .fetch_sub(byte_delta.unsigned_abs(), Ordering::Relaxed);
                        }
                        if matches!(ret, Ok(Some(_)) | Err(_))
                            && let Some((_, removed)) = packet_merges.remove(&key)
                        {
                            let leftover = removed.buffered_bytes();
                            if leftover > 0 {
                                packet_merger_bytes.fetch_sub(leftover, Ordering::Relaxed);
                            }
                        }
                        ret
                    }
                };

                match merged_packet {
                    Ok(Some(packet)) => {
                        let Ok(permit) = handler_permits.clone().try_acquire_owned() else {
                            tracing::warn!(
                                from_peer = packet.from_peer,
                                transaction_id = packet.transaction_id,
                                "dropping RPC request because inflight handler limit reached"
                            );
                            continue;
                        };
                        let Some(handler_tasks) = handler_tasks_weak.upgrade() else {
                            tracing::error!("rpc server handler task set is dropped");
                            return;
                        };
                        let mut handler_tasks = handler_tasks.lock();
                        if stopped.load(Ordering::Relaxed) {
                            return;
                        }
                        let sender = mpsc.get_sink();
                        let reg = reg.clone();
                        let tunnel_info = tunnel_info.clone();
                        let metrics = metrics.clone();
                        handler_tasks.spawn(async move {
                            let _permit = permit;
                            Self::handle_rpc(
                                sender,
                                packet,
                                reg,
                                tunnel_info,
                                metrics,
                                authenticated_from_peer,
                            )
                            .await;
                        });
                    }
                    Ok(None) => {}
                    Err(err) => {
                        tracing::error!("Failed to feed packet to merger, {}", err);
                    }
                }
            }
        });

        let packet_mergers = self.packet_mergers.clone();
        let packet_merger_bytes = self.packet_merger_bytes.clone();
        self.tasks.lock().spawn(async move {
            loop {
                crate::foundation::time::sleep(crate::foundation::time::Duration::from_secs(5))
                    .await;
                let mut removed_bytes = 0usize;
                let mut removed_count = 0usize;
                packet_mergers.retain(|_, v| {
                    let keep = v.last_updated().elapsed().as_secs() < 10
                        && v.created_at().elapsed().as_secs() < 30;
                    if !keep {
                        removed_bytes = removed_bytes.saturating_add(v.buffered_bytes());
                        removed_count += 1;
                    }
                    keep
                });
                if removed_bytes > 0 {
                    packet_merger_bytes.fetch_sub(removed_bytes, Ordering::Relaxed);
                }
                if removed_count > 0 && packet_mergers.capacity() > packet_mergers.len() * 2 + 32 {
                    packet_mergers.shrink_to_fit();
                }
            }
        });
    }

    async fn handle_rpc_request(
        packet: RpcPacket,
        descriptor: common::RpcDescriptor,
        reg: Arc<ServiceRegistry>,
        tunnel_info: Option<TunnelInfo>,
        authenticated_from_peer: Option<PeerId>,
    ) -> Result<Bytes> {
        let body = decode_rpc_body(packet.compression_info, packet.body).await?;
        let rpc_request = RpcRequest::decode(Bytes::from(body))?;
        dispatch_request(
            reg.as_ref(),
            descriptor,
            rpc_request,
            tunnel_info,
            authenticated_from_peer,
        )
        .await
    }

    async fn handle_rpc(
        sender: MpscTunnelSender,
        packet: RpcPacket,
        reg: Arc<ServiceRegistry>,
        tunnel_info: Option<TunnelInfo>,
        metrics: Option<ArcRpcMetrics>,
        authenticated_from_peer: Option<PeerId>,
    ) {
        let from_peer = packet.from_peer;
        let to_peer = packet.to_peer;
        let transaction_id = packet.transaction_id;
        let trace_id = packet.trace_id;
        let Some(desc) = packet.descriptor.clone() else {
            tracing::warn!("received RPC request without a descriptor");
            return;
        };
        let labels = metrics.as_ref().map(|_| {
            let method_name = reg.get_method_name(&desc).unwrap_or("<Nil>".to_owned());
            RpcMetricLabels {
                network_name: desc.domain_name.clone(),
                src_peer_id: from_peer,
                dst_peer_id: to_peer,
                service_name: desc.service_name.clone(),
                method_name,
            }
        });

        if let (Some(metrics), Some(labels)) = (&metrics, &labels) {
            metrics.server_rx(labels);
        }

        let mut resp_msg = RpcResponse::default();
        let now = crate::foundation::time::Instant::now();

        let compression_info = packet.compression_info;
        let resp_bytes = Self::handle_rpc_request(
            packet,
            desc.clone(),
            reg,
            tunnel_info,
            authenticated_from_peer,
        )
        .await;

        match resp_bytes {
            Ok(r) => {
                resp_msg.response = r.into();
                if let (Some(metrics), Some(labels)) = (&metrics, &labels) {
                    metrics.server_tx(labels, now.elapsed().as_millis() as u64);
                }
            }
            Err(err) => {
                if let (Some(metrics), Some(labels)) = (&metrics, &labels) {
                    metrics.server_error(
                        labels,
                        Some(format!("{:?}", err)),
                        now.elapsed().as_millis() as u64,
                    );
                }
                resp_msg.error = Some((&err).into());
            }
        };
        resp_msg.runtime_us = now.elapsed().as_micros() as u64;

        let raw_resp = resp_msg.encode_to_vec();
        let (compressed_resp, algo) = match compress_packet(
            compression_info.unwrap_or_default().accepted_algo(),
            &raw_resp,
        )
        .await
        {
            Ok(res) => res,
            Err(err) => {
                tracing::warn!(
                    ?err,
                    "RPC response compression failed, sending uncompressed"
                );
                (raw_resp, common::CompressionAlgoPb::None)
            }
        };

        let packets = match try_build_rpc_packet(BuildRpcPacketArgs {
            from_peer: to_peer,
            to_peer: from_peer,
            rpc_desc: desc,
            transaction_id,
            is_req: false,
            content: &compressed_resp,
            trace_id,
            compression_info: RpcCompressionInfo {
                algo: algo.into(),
                accepted_algo: accepted_compression_algo().into(),
            },
        }) {
            Ok(packets) => packets,
            Err(error) => {
                tracing::warn!(%error, transaction_id, "cannot encode RPC response");
                return;
            }
        };
        if let Err(err) = sender.send(crate::packet::ZCPacket::batch(packets)).await {
            tracing::error!(?err, "Failed to send response packet");
        }
    }

    /// 关闭服务端传输。
    pub fn close(&self) {
        self.transport.lock().close();
    }

    /// 停止服务端后台任务。
    pub async fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
        self.close();
        let (mut tasks, mut handler_tasks) = {
            let mut task_slot = self.tasks.lock();
            let mut handler_task_slot = self.handler_tasks.lock();
            (
                std::mem::replace(&mut *task_slot, JoinSet::new()),
                std::mem::replace(&mut *handler_task_slot, JoinSet::new()),
            )
        };
        tasks.abort_all();
        handler_tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        while handler_tasks.join_next().await.is_some() {}
    }
}

#[cfg(any(test, feature = "test-utils"))]
mod test_utils {
    use super::Server;

    impl Server {
        #[doc(hidden)]
        pub fn inflight_count(&self) -> usize {
            self.packet_mergers.len()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;
    use crate::proto::{
        peer_rpc::{
            GetGlobalPeerMapRequest, GetGlobalPeerMapResponse, PeerCenterRpc, PeerCenterRpcServer,
            ReportPeersRequest, ReportPeersResponse,
        },
        rpc_types::{self, controller::BaseController, descriptor::ServiceDescriptor},
    };

    #[derive(Clone)]
    struct CapturingPeerCenter {
        last_authenticated_sender: Arc<AtomicU32>,
    }

    #[async_trait::async_trait]
    impl PeerCenterRpc for CapturingPeerCenter {
        type Controller = BaseController;

        async fn report_peers(
            &self,
            _: BaseController,
            _req: ReportPeersRequest,
        ) -> std::result::Result<ReportPeersResponse, rpc_types::error::Error> {
            let sender = crate::rpc::dispatch::current_rpc_from_peer_id().unwrap_or(0);
            self.last_authenticated_sender
                .store(sender, Ordering::Release);
            Ok(ReportPeersResponse::default())
        }

        async fn get_global_peer_map(
            &self,
            _: BaseController,
            _req: GetGlobalPeerMapRequest,
        ) -> std::result::Result<GetGlobalPeerMapResponse, rpc_types::error::Error> {
            Ok(GetGlobalPeerMapResponse::default())
        }
    }

    #[tokio::test]
    async fn server_drops_mismatched_outer_peer_header_and_exposes_authenticated_sender() {
        let server = Server::new();
        let captured = Arc::new(AtomicU32::new(0));
        let svc = PeerCenterRpcServer::new(CapturingPeerCenter {
            last_authenticated_sender: captured.clone(),
        });
        let desc = crate::proto::rpc_types::handler::Handler::service_descriptor(&svc);
        server.registry().register(svc, "net");
        server.run();

        let sink = server.get_transport_sink();
        let mut stream = server.get_transport_stream();
        let rpc_desc = common::RpcDescriptor {
            domain_name: "net".to_owned(),
            proto_name: desc.proto_name().to_owned(),
            service_name: desc.name().to_owned(),
            method_index: 1,
        };
        let rpc_req = RpcRequest {
            request: ReportPeersRequest {
                my_peer_id: 22,
                peer_infos: None,
            }
            .encode_to_vec(),
            timeout_ms: 1000,
            ..Default::default()
        }
        .encode_to_vec();

        let no_compression = RpcCompressionInfo {
            algo: common::CompressionAlgoPb::None as i32,
            accepted_algo: common::CompressionAlgoPb::None as i32,
        };
        // 1. Forged inner RpcPacket.from_peer (99) vs outer PeerManagerHeader.from_peer_id (22) must be dropped.
        let mut forged = try_build_rpc_packet(BuildRpcPacketArgs {
            from_peer: 99,
            to_peer: 10,
            rpc_desc: rpc_desc.clone(),
            transaction_id: 1,
            is_req: true,
            content: &rpc_req,
            trace_id: 0,
            compression_info: no_compression,
        })
        .unwrap()
        .pop()
        .unwrap();
        forged
            .mut_peer_manager_header()
            .unwrap()
            .from_peer_id
            .set(22);
        sink.send(forged).await.unwrap();

        // 2. Valid packet with matching outer/inner headers succeeds and exposes authenticated sender (22).
        let valid = try_build_rpc_packet(BuildRpcPacketArgs {
            from_peer: 22,
            to_peer: 10,
            rpc_desc,
            transaction_id: 2,
            is_req: true,
            content: &rpc_req,
            trace_id: 0,
            compression_info: no_compression,
        })
        .unwrap()
        .pop()
        .unwrap();
        sink.send(valid).await.unwrap();

        let resp_pkt =
            crate::foundation::time::timeout(std::time::Duration::from_secs(2), stream.next())
                .await
                .expect("expected RPC response")
                .expect("stream closed")
                .expect("stream error");
        let resp = RpcPacket::decode(resp_pkt.payload()).unwrap();
        assert_eq!(resp.transaction_id, 2);
        assert_eq!(captured.load(Ordering::Acquire), 22);

        server.stop().await;
    }
}
