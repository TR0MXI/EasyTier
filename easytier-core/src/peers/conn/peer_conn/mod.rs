mod handshake;
pub(crate) mod session_filter;
use session_filter::PeerSessionTunnelFilter;

use arc_swap::ArcSwapOption;
use crossbeam_utils::atomic::AtomicCell;
use futures::{StreamExt, TryFutureExt};
use parking_lot::Mutex as SyncMutex;
use std::{
    any::Any,
    fmt::Debug,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
};

use tokio::sync::{Mutex, mpsc};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use guarden::guard;
use hmac::Mac;
use prost::Message;

use tokio::{sync::broadcast, task::JoinSet};

use tracing::Instrument;
use zerocopy::IntoBytes;

use snow::{HandshakeState, params::NoiseParams};

use crate::foundation::time::{Duration, timeout};

use super::{
    fec::{PeerConnFec, PeerConnFecIo},
    peer_conn_liveness::{FEATURE as LIVENESS_ECHO_FEATURE, PeerConnLiveness},
    peer_conn_ping::PeerConnPinger,
    peer_session::{NegotiatedPeerSession, PeerSession, PeerSessionAction},
};
use crate::{
    config::PeerConnectionOrigin,
    peers::{
        PacketRecvChan, PeerPacketIngress,
        context::{CorePeerContext, NetworkIdentity, NetworkSecretDigest},
        recv_queue::DirectPeerData,
        send_peer_packet_to_chan,
        traffic_metrics::data_packet_payload_len,
    },
};
use crate::{
    config::PeerId,
    foundation::stats::CounterHandle,
    packet::{PacketType, ZCPacket},
    peers::conn::peer_session::{PeerSessionStore, SessionKey, UpsertResponderSessionReturn},
    peers::error::Error,
    proto::{
        common::{SecureModeConfig, TunnelInfo},
        core_peer::peer::{PeerConnInfo, PeerConnStats},
        peer_rpc::{
            HandshakeRequest, PeerConnNoiseMsg1Pb, PeerConnNoiseMsg2Pb, PeerConnNoiseMsg3Pb,
            PeerConnSessionActionPb, PeerIdentityType, SecureAuthLevel,
        },
    },
    tunnel::{
        Tunnel, TunnelError, ZCPacketStream,
        filter::{StatsRecorderTunnelFilter, TunnelFilter, TunnelFilterChain, TunnelWithFilter},
        mpsc::{MpscTunnel, MpscTunnelSender, is_heartbeat},
        stats::{Throughput, WindowLatency},
    },
};

use crate::config::PeerConnId;

const MAGIC: u32 = 0xd1e1a5e1;
const VERSION: u32 = 1;

/// 客户端持有网络密钥的证明。
#[derive(Debug)]
struct SecretProof {
    challenge: Vec<u8>,
    proof: Vec<u8>,
}

enum HandshakeRole<'a> {
    Initiator {
        pinned_pubkey: Option<&'a [u8]>,
        has_network_secret: bool,
    },
    Responder,
}

/// Noise 握手协商结果。
#[derive(Debug)]
#[allow(dead_code)]
struct NoiseHandshakeResult {
    peer_id: PeerId,
    session: Arc<PeerSession>,
    local_static_pubkey: Vec<u8>,
    remote_static_pubkey: Vec<u8>,
    secure_auth_level: SecureAuthLevel,
    peer_identity_type: PeerIdentityType,
    remote_network_name: String,

    secret_digest: NetworkSecretDigest,

    // 外部网络管理器将质询发给已获准的节点，并用其返回的证明校验身份。
    client_secret_proof: Option<SecretProof>,
    remote_features: Vec<String>,
}

pub struct PeerConnCloseNotify {
    conn_id: PeerConnId,
    sender: SyncMutex<Option<broadcast::Sender<()>>>,
}

impl PeerConnCloseNotify {
    fn new(conn_id: PeerConnId) -> Self {
        let (sender, _) = broadcast::channel(1);
        Self {
            conn_id,
            sender: SyncMutex::new(Some(sender)),
        }
    }

    fn notify_close(&self) {
        let sender = self.sender.lock().take();
        drop(sender);
    }

    pub fn get_waiter(&self) -> Option<broadcast::Receiver<()>> {
        self.sender
            .lock()
            .as_ref()
            .map(broadcast::Sender::subscribe)
    }

    pub fn get_conn_id(&self) -> PeerConnId {
        self.conn_id
    }

    pub fn is_closed(&self) -> bool {
        self.sender.lock().is_none()
    }
}

pub struct PeerConn {
    conn_id: PeerConnId,
    origin: PeerConnectionOrigin,

    my_peer_id: PeerId,
    peer_id_hint: Option<PeerId>,
    context: Arc<CorePeerContext>,

    secure_mode_cfg: Option<SecureModeConfig>,
    session_filter: PeerSessionTunnelFilter,
    noise_handshake_result: Option<NoiseHandshakeResult>,

    // 持有发送隧道，直到连接被释放。
    _tunnel: SyncMutex<Box<dyn Any + Send + 'static>>,
    sink: MpscTunnelSender,
    send_queue_full: Option<CounterHandle>,
    recv: Mutex<Option<Pin<Box<dyn ZCPacketStream>>>>,
    tunnel_info: Option<TunnelInfo>,

    tasks: JoinSet<Result<(), TunnelError>>,

    info: Option<HandshakeRequest>,
    is_client: Option<bool>,

    close_event_notifier: Arc<PeerConnCloseNotify>,

    ctrl_resp_sender: broadcast::Sender<ZCPacket>,

    latency_stats: Arc<WindowLatency>,
    pub(super) fast_ping: Arc<AtomicBool>,
    throughput: Arc<Throughput>,
    loss_rate_stats: Arc<AtomicU32>,
    liveness: PeerConnLiveness,
    fec: Option<Arc<PeerConnFec>>,

    peer_session_store: Arc<PeerSessionStore>,
    my_encrypt_algo: String,
}

impl Debug for PeerConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerConn")
            .field("conn_id", &self.conn_id)
            .field("my_peer_id", &self.my_peer_id)
            .field("info", &self.info)
            .finish()
    }
}

impl PeerConn {
    #[cfg(test)]
    pub(crate) fn new(
        my_peer_id: PeerId,
        context: Arc<CorePeerContext>,
        tunnel: Box<dyn Tunnel>,
        peer_session_store: Arc<PeerSessionStore>,
    ) -> Self {
        Self::new_with_peer_id_hint_and_origin(
            my_peer_id,
            context,
            tunnel,
            None,
            peer_session_store,
            PeerConnectionOrigin::Manual,
        )
    }

    pub(crate) fn new_with_peer_id_hint_and_origin(
        my_peer_id: PeerId,
        context: Arc<CorePeerContext>,
        tunnel: Box<dyn Tunnel>,
        peer_id_hint: Option<PeerId>,
        peer_session_store: Arc<PeerSessionStore>,
        origin: PeerConnectionOrigin,
    ) -> Self {
        let flags = context.settings.flags();
        let tunnel_info = tunnel.info();
        let (ctrl_sender, _ctrl_receiver) = broadcast::channel(8);

        let secure_mode_cfg = context.settings.secure_mode();
        let session_filter = PeerSessionTunnelFilter::new_with_peer(
            my_peer_id,
            secure_mode_cfg
                .as_ref()
                .map(|cfg| cfg.enabled)
                .unwrap_or(false),
        );

        let peer_conn_tunnel_filter = StatsRecorderTunnelFilter::new();
        let throughput = peer_conn_tunnel_filter.filter_output();
        let liveness = PeerConnLiveness::new();
        let filter_chain = TunnelFilterChain::new(session_filter.clone(), peer_conn_tunnel_filter)
            .chain(liveness.clone());
        let fec = tunnel_info
            .as_ref()
            .is_some_and(|info| info.tunnel_type == "udp")
            .then(|| {
                Arc::new(PeerConnFec::new(
                    &flags,
                    Some(context.traffic.udp_fec_metrics()),
                ))
            });
        let (recv, sink, tunnel_owner): (_, _, Box<dyn Any + Send>) = if let Some(fec) = &fec {
            let mut io = PeerConnFecIo::new(tunnel, filter_chain, fec.clone());
            (io.get_stream(), io.get_sink(), Box::new(io))
        } else {
            let peer_conn_tunnel = TunnelWithFilter::new(tunnel, filter_chain);
            let mut mpsc_tunnel =
                MpscTunnel::new_peer_conn(peer_conn_tunnel, Duration::from_secs(7));
            (
                mpsc_tunnel.get_stream(),
                mpsc_tunnel.get_sink(),
                Box::new(guard!([mut mpsc_tunnel] mpsc_tunnel.close())),
            )
        };

        let conn_id = PeerConnId::new_v4();
        let my_encrypt_algo = flags.encryption_algorithm;

        PeerConn {
            conn_id,
            origin,

            my_peer_id,
            peer_id_hint,
            context,

            secure_mode_cfg,
            session_filter,
            noise_handshake_result: None,

            _tunnel: SyncMutex::new(tunnel_owner),
            sink,
            send_queue_full: None,
            recv: Mutex::new(Some(recv)),
            tunnel_info,

            tasks: JoinSet::new(),

            info: None,
            is_client: None,

            close_event_notifier: Arc::new(PeerConnCloseNotify::new(conn_id)),

            ctrl_resp_sender: ctrl_sender,

            latency_stats: Arc::new(WindowLatency::new(15)),
            fast_ping: Arc::new(AtomicBool::new(false)),
            throughput,
            loss_rate_stats: Arc::new(AtomicU32::new(0)),
            liveness,
            fec,

            peer_session_store,
            my_encrypt_algo,
        }
    }

    fn local_features(&self) -> Vec<String> {
        let mut features = vec![LIVENESS_ECHO_FEATURE.to_owned()];
        if let Some(fec) = &self.fec {
            features.extend_from_slice(fec.local_features());
        }
        features
    }

    fn get_peer_session_store(&self) -> &Arc<PeerSessionStore> {
        &self.peer_session_store
    }

    pub fn is_secure_mode_enabled(&self) -> bool {
        self.secure_mode_cfg
            .as_ref()
            .map(|cfg| cfg.enabled)
            .unwrap_or(false)
    }

    // 私钥和公钥。
    fn get_keypair(&self) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let cfg = self
            .secure_mode_cfg
            .as_ref()
            .ok_or_else(|| Error::WaitRespError("secure mode config not set".to_owned()))?;
        Ok((
            cfg.private_key()?.as_bytes().to_vec(),
            cfg.public_key()?.as_bytes().to_vec(),
        ))
    }

    pub fn get_conn_id(&self) -> PeerConnId {
        self.conn_id
    }

    pub(crate) fn is_attached(&self) -> bool {
        self.origin == PeerConnectionOrigin::Attached
    }

    pub fn is_hole_punched(&self) -> bool {
        matches!(
            self.origin,
            PeerConnectionOrigin::TcpHolePunch | PeerConnectionOrigin::UdpHolePunch
        )
    }

    fn max_ping_interval(&self) -> Duration {
        match self.origin {
            // TCP 打洞连接需要较频繁地发送保活流量。
            PeerConnectionOrigin::TcpHolePunch => Duration::from_secs(1),
            PeerConnectionOrigin::Manual
            | PeerConnectionOrigin::Direct
            | PeerConnectionOrigin::Listener
            | PeerConnectionOrigin::UdpHolePunch
            | PeerConnectionOrigin::Attached => Duration::from_secs(32),
        }
    }

    pub fn is_closed(&self) -> bool {
        self.close_event_notifier.is_closed()
    }

    fn record_control_tx(&self, network_name: &str, bytes: u64) {
        self.context.traffic.record_control_tx(network_name, bytes);
    }

    fn record_control_rx(&self, network_name: &str, bytes: u64) {
        self.context.traffic.record_control_rx(network_name, bytes);
    }

    #[cfg(test)]
    pub async fn start_recv_loop(&mut self, general: PacketRecvChan) {
        self.start_recv_loop_with_data_queue(general, None);
    }

    pub(super) fn start_recv_loop_with_data_queue(
        &mut self,
        general: PacketRecvChan,
        data_sender: Option<mpsc::Sender<ZCPacket>>,
    ) {
        let mut stream = self.recv.get_mut().take().unwrap();
        let sink = self.sink.clone();
        let close_event_notifier = self.close_event_notifier.clone();
        let ctrl_sender = self.ctrl_resp_sender.clone();
        let conn_info_for_instrument = self.get_conn_info();
        let context = self.context.clone();
        let ingress = PeerPacketIngress::Peer {
            peer_id: self.get_peer_id(),
            conn_id: self.conn_id,
            origin: self.origin,
        };
        let direct_data = data_sender.and_then(|sender| {
            DirectPeerData::bind(
                sender,
                self.my_peer_id,
                ingress,
                self.is_secure_mode_enabled(),
            )
        });
        let control_network_name = conn_info_for_instrument.network_name.clone();

        let is_foreign_network = conn_info_for_instrument.network_name
            != self.context.settings.network_identity().network_name;
        let recv_limiter = self
            .context
            .limits
            .recv_limiter(&conn_info_for_instrument.network_name, is_foreign_network);

        self.tasks.spawn(
            async move {
                tracing::info!("start recving peer conn packet");
                let mut task_ret = Ok(());
                while let Some(ret) = stream.next().await {
                    if ret.is_err() {
                        tracing::error!(error = ?ret, "peer conn recv error");
                        task_ret = Err(ret.err().unwrap());
                        break;
                    }

                    let mut zc_packet = ret.unwrap();
                    let buf_len = zc_packet.buf_len() as u64;
                    if let Some(limiter) = &recv_limiter
                        && let Some(payload_len) = data_packet_payload_len(&zc_packet)
                        && !limiter.try_consume(payload_len)
                    {
                        continue;
                    }
                    let Some(peer_mgr_hdr) = zc_packet.peer_manager_header() else {
                        tracing::error!(
                            "unexpected packet: {:?}, cannot decode peer manager hdr",
                            zc_packet
                        );
                        break;
                    };

                    if peer_mgr_hdr.packet_type == PacketType::Ping as u8 {
                        context
                            .traffic
                            .record_control_rx(&control_network_name, buf_len);
                        zc_packet.mut_peer_manager_header().unwrap().packet_type =
                            PacketType::Pong as u8;
                        if let Err(e) = sink.send(zc_packet).await {
                            tracing::error!(?e, "peer conn send req error");
                        } else {
                            context
                                .traffic
                                .record_control_tx(&control_network_name, buf_len);
                        }
                    } else if peer_mgr_hdr.packet_type == PacketType::Pong as u8 {
                        context
                            .traffic
                            .record_control_rx(&control_network_name, buf_len);
                        if let Err(e) = ctrl_sender.send(zc_packet) {
                            tracing::error!(?e, "peer conn send ctrl resp error");
                        }
                    } else {
                        let sent = match &direct_data {
                            Some(data) if data.accepts(peer_mgr_hdr, zc_packet.batch_len()) => {
                                data.sender.send(zc_packet).await
                            }
                            _ => send_peer_packet_to_chan(&general, zc_packet, ingress).await,
                        };
                        if sent.is_err() {
                            break;
                        }
                    }
                }

                tracing::info!("end recving peer conn packet");

                drop(sink);
                close_event_notifier.notify_close();

                task_ret
            }
            .instrument(
                tracing::info_span!("peer conn recv loop", conn_info = ?conn_info_for_instrument),
            ),
        );
    }

    pub fn start_pingpong(&mut self) {
        let mut pingpong = PeerConnPinger {
            my_peer_id: self.my_peer_id,
            peer_id: self.get_peer_id(),
            sink: self.sink.clone(),
            ctrl_sender: self.ctrl_resp_sender.clone(),
            latency_stats: self.latency_stats.clone(),
            loss_rate_stats: self.loss_rate_stats.clone(),
            throughput_stats: self.throughput.clone(),
            traffic: self.context.traffic.clone(),
            network_name: self.get_conn_info().network_name,
            liveness: self.liveness.clone(),
            max_interval: self.max_ping_interval(),
            fast_ping: self.fast_ping.clone(),
        };

        let close_event_notifier = self.close_event_notifier.clone();
        let conn_id = self.conn_id;

        self.tasks.spawn(
            async move {
                pingpong.pingpong().await;

                tracing::warn!(?pingpong, "pingpong task exit");

                close_event_notifier.notify_close();

                Ok(())
            }
            .instrument(tracing::info_span!("peer_conn_pingpong", ?conn_id)),
        );
    }

    pub(super) fn set_network_queue_slots(&mut self, slots: Arc<tokio::sync::Semaphore>) {
        self.sink.set_network_slots(slots);
    }

    pub(super) fn set_send_queue_full_counter(&mut self, counter: CounterHandle) {
        self.send_queue_full = Some(counter);
    }

    pub async fn send_msg(&self, msg: ZCPacket) -> Result<(), Error> {
        // 普通队列拥塞时不能阻塞共享分派器，溢出时丢弃当前条目及其包含的整个 RPC 批次。
        let result = if is_heartbeat(&msg) {
            self.sink.send(msg).await
        } else {
            let result = self.sink.try_send(msg);
            if result.is_ok() && self.sink.should_yield_after_send() {
                // 让写入任务先运行，避免生产者在下一轮连续丢包。此处不等待容量，也不重试已丢弃的条目。
                tokio::task::yield_now().await;
            }
            result
        };
        if let Err(error) = result {
            if matches!(error, TunnelError::BufferFull) {
                if let Some(counter) = &self.send_queue_full {
                    counter.inc();
                }
            } else {
                self.close_event_notifier.notify_close();
            }
            return Err(error.into());
        }
        Ok(())
    }

    pub fn get_peer_id(&self) -> PeerId {
        self.info.as_ref().unwrap().my_peer_id
    }

    pub fn get_network_identity(&self) -> NetworkIdentity {
        let info = self.info.as_ref().unwrap();
        let mut ret = NetworkIdentity {
            network_name: info.network_name.clone(),
            network_secret: None,
            network_secret_digest: Some([0u8; 32]),
        };
        ret.network_secret_digest
            .as_mut()
            .unwrap()
            .copy_from_slice(&info.network_secret_digest);
        ret
    }

    fn matches_local_secret_proof(&self) -> bool {
        let Some(secret_proof) = self
            .noise_handshake_result
            .as_ref()
            .and_then(|noise| noise.client_secret_proof.as_ref())
        else {
            return false;
        };

        self.context
            .settings
            .secret_proof(&secret_proof.challenge)
            .is_some_and(|mac| mac.verify_slice(&secret_proof.proof).is_ok())
    }

    pub fn matches_local_network_secret(&self) -> bool {
        if self.matches_local_secret_proof() {
            return true;
        }

        let my_identity = self.context.settings.network_identity();
        let peer_identity = self.get_network_identity();

        !crate::config::digest_is_empty(my_identity.secret_digest().as_ref())
            && !crate::config::digest_is_empty(peer_identity.secret_digest().as_ref())
            && my_identity.secret_digest() == peer_identity.secret_digest()
    }

    pub fn get_close_notifier(&self) -> Arc<PeerConnCloseNotify> {
        self.close_event_notifier.clone()
    }

    #[cfg(test)]
    pub(super) fn record_latency_for_test(&self, latency_us: u32) {
        self.latency_stats.record_latency(latency_us);
    }

    pub fn get_stats(&self) -> PeerConnStats {
        PeerConnStats {
            latency_us: self.latency_stats.get_latency_us(),

            tx_bytes: self.throughput.tx_bytes(),
            rx_bytes: self.throughput.rx_bytes(),

            tx_packets: self.throughput.tx_packets(),
            rx_packets: self.throughput.rx_packets(),
        }
    }

    pub fn get_conn_info(&self) -> PeerConnInfo {
        let info = self.info.as_ref().unwrap();
        PeerConnInfo {
            conn_id: self.conn_id.to_string(),
            my_peer_id: self.my_peer_id,
            peer_id: self.get_peer_id(),
            features: info.features.clone(),
            tunnel: self.tunnel_info.clone(),
            stats: Some(self.get_stats()),
            fec: self.fec.as_ref().map(|fec| fec.stats()),
            loss_rate: (f64::from(self.loss_rate_stats.load(Ordering::Relaxed)) / 100.0) as f32,
            is_client: self.is_client.unwrap_or_default(),
            network_name: info.network_name.clone(),
            is_closed: self.close_event_notifier.is_closed(),
            noise_local_static_pubkey: self
                .noise_handshake_result
                .as_ref()
                .map(|x| x.local_static_pubkey.clone())
                .unwrap_or_default(),
            noise_remote_static_pubkey: self
                .noise_handshake_result
                .as_ref()
                .map(|x| x.remote_static_pubkey.clone())
                .unwrap_or_default(),
            secure_auth_level: self
                .noise_handshake_result
                .as_ref()
                .map(|x| x.secure_auth_level as i32)
                .unwrap_or_default(),
            peer_identity_type: self
                .noise_handshake_result
                .as_ref()
                .map(|x| x.peer_identity_type as i32)
                .unwrap_or(PeerIdentityType::Admin as i32),
        }
    }

    pub fn get_peer_identity_type(&self) -> PeerIdentityType {
        self.noise_handshake_result
            .as_ref()
            .map(|x| x.peer_identity_type)
            .unwrap_or(PeerIdentityType::Admin)
    }

    pub fn set_peer_id(&mut self, peer_id: PeerId) {
        if self.info.is_some() {
            panic!("set_peer_id should only be called before handshake");
        }
        self.my_peer_id = peer_id;
        self.session_filter.set_my_peer_id(peer_id);
    }

    pub fn get_my_peer_id(&self) -> PeerId {
        self.my_peer_id
    }
}

impl Drop for PeerConn {
    fn drop(&mut self) {
        // 手动释放连接不会触发通知。
        self.close_event_notifier.notify_close();
    }
}

#[cfg(test)]
mod fec_tests;

#[cfg(test)]
mod tests;
