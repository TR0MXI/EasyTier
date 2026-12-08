use parking_lot::Mutex;
use std::{
    marker::PhantomData,
    pin::Pin,
    sync::{Arc, LazyLock, atomic::Ordering},
};

use atomic_shim::AtomicI64;
use bytes::Bytes;
use dashmap::DashMap;
use futures::{StreamExt, TryStreamExt};
use prost::Message;
use tokio::{sync::oneshot, task::JoinSet};

use crate::{
    config::PeerId,
    foundation::{
        small_map_shard_amount,
        stats::{ArcRpcMetrics, RpcMetricLabels, RpcMetricsProvider},
        time::timeout,
    },
    proto::{
        common::{RpcCompressionInfo, RpcDescriptor, RpcPacket, RpcRequest, RpcResponse},
        rpc_types::controller::Controller,
        rpc_types::descriptor::MethodDescriptor,
        rpc_types::error::{Error, Result},
        rpc_types::{__rt::RpcClientFactory, descriptor::ServiceDescriptor, handler::Handler},
    },
    rpc::packet::{
        BuildRpcPacketArgs, PacketMerger, accepted_compression_algo, compress_packet,
        decode_rpc_body, try_build_rpc_packet,
    },
    tunnel::{
        Tunnel, TunnelError, ZCPacketStream,
        mpsc::{MpscTunnel, MpscTunnelSender},
        ring::create_ring_tunnel_pair,
    },
};

use super::{RpcTransactId, Transport};

static CUR_TID: LazyLock<AtomicI64> = LazyLock::new(|| AtomicI64::new(rand::random()));

type RpcPacketSender = oneshot::Sender<RpcPacket>;
type RpcPacketReceiver = oneshot::Receiver<RpcPacket>;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct InflightRequestKey {
    from_peer_id: PeerId,
    to_peer_id: PeerId,
    transaction_id: RpcTransactId,
}

struct InflightRequest {
    sender: Option<RpcPacketSender>,
    merger: PacketMerger,
    start_time: crate::foundation::time::Instant,
}

impl std::fmt::Debug for InflightRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InflightRequest")
            .field("has_sender", &self.sender.is_some())
            .field("start_time", &self.start_time)
            .finish()
    }
}

struct InflightCleanup {
    table: InflightRequestTable,
    key: InflightRequestKey,
}

impl Drop for InflightCleanup {
    fn drop(&mut self) {
        self.table.remove(&self.key);
    }
}

/// RPC 客户端缓存的对端能力和活动时间。
#[derive(Debug, Clone, Default)]
pub struct PeerInfo {
    /// 对端的节点标识。
    pub peer_id: PeerId,
    /// 协商出的压缩能力。
    pub compression_info: RpcCompressionInfo,
    /// 最近一次与该节点通信的时间。
    pub last_active: Option<crate::foundation::time::Instant>,
}

type InflightRequestTable = Arc<DashMap<InflightRequestKey, InflightRequest>>;
/// 按节点索引的 RPC 对端缓存。
pub type PeerInfoTable = Arc<DashMap<PeerId, PeerInfo>>;

/// 关联请求、响应和超时的 RPC 客户端。
pub struct Client {
    mpsc: Mutex<MpscTunnel<Box<dyn Tunnel>>>,
    transport: Mutex<Transport>,
    inflight_requests: InflightRequestTable,
    peer_info: PeerInfoTable,
    tasks: Mutex<JoinSet<()>>,
    metrics: Option<ArcRpcMetrics>,
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

impl Client {
    /// 创建 RPC 客户端。
    pub fn new() -> Self {
        let (ring_a, ring_b) = create_ring_tunnel_pair();
        Self {
            mpsc: Mutex::new(MpscTunnel::new(ring_a, None)),
            transport: Mutex::new(MpscTunnel::new(ring_b, None)),
            inflight_requests: Arc::new(DashMap::with_shard_amount(small_map_shard_amount())),
            peer_info: Arc::new(DashMap::with_shard_amount(small_map_shard_amount())),
            tasks: Mutex::new(JoinSet::new()),
            metrics: None,
        }
    }

    /// 使用实例统计管理器创建客户端。
    pub fn new_with_stats_manager<T>(stats_manager: T) -> Self
    where
        T: RpcMetricsProvider,
    {
        let mut client = Self::new();
        client.metrics = stats_manager.into_rpc_metrics();
        client
    }

    /// 创建带指定指标接收器的客户端。
    pub fn new_with_metrics(metrics: ArcRpcMetrics) -> Self {
        let mut client = Self::new();
        client.metrics = Some(metrics);
        client
    }

    /// 取得向客户端交付传输包的入口。
    pub fn get_transport_sink(&self) -> MpscTunnelSender {
        self.transport.lock().get_sink()
    }

    /// 取得客户端待发送的传输包流。
    pub fn get_transport_stream(&self) -> Pin<Box<dyn ZCPacketStream>> {
        self.transport.lock().get_stream()
    }

    /// 启动请求收发及超时处理。
    pub fn run(&self) {
        let mut tasks = self.tasks.lock();

        let peer_infos = self.peer_info.clone();
        let inflight_cleanup = self.inflight_requests.clone();
        tasks.spawn(async move {
            loop {
                crate::foundation::time::sleep(std::time::Duration::from_secs(30)).await;
                let now = crate::foundation::time::Instant::now();
                let before = peer_infos.len();
                peer_infos.retain(|_, v| {
                    if let Some(last_active) = v.last_active {
                        return now.duration_since(last_active)
                            < std::time::Duration::from_secs(120);
                    }
                    true
                });
                if peer_infos.len() < before && peer_infos.capacity() > peer_infos.len() * 2 + 32 {
                    peer_infos.shrink_to_fit();
                }
                if inflight_cleanup.capacity() > inflight_cleanup.len() * 2 + 128 {
                    inflight_cleanup.shrink_to_fit();
                }
            }
        });

        let mut rx = self
            .mpsc
            .lock()
            .get_stream()
            .map_ok(|packet| {
                futures::stream::iter(packet.into_batch().map(Ok::<_, crate::tunnel::TunnelError>))
            })
            .try_flatten();
        let inflight_requests = self.inflight_requests.clone();
        tasks.spawn(async move {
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
                let packet = match RpcPacket::decode(packet.payload()) {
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
                        "dropping RPC response with mismatched outer peer header"
                    );
                    continue;
                }

                if packet.is_request {
                    tracing::warn!(
                        transaction_id = packet.transaction_id,
                        "Received non-response packet"
                    );
                    continue;
                }

                let key = InflightRequestKey {
                    from_peer_id: packet.to_peer,
                    to_peer_id: packet.from_peer,
                    transaction_id: packet.transaction_id,
                };

                let Some(mut inflight_request) = inflight_requests.get_mut(&key) else {
                    tracing::warn!(?key, "No inflight request found for key");
                    continue;
                };

                tracing::trace!(
                    ?key,
                    piece_idx = packet.piece_idx,
                    "Received response packet"
                );

                let ret = inflight_request.merger.feed(packet);
                match ret {
                    Ok(Some(rpc_packet)) => {
                        let sender = inflight_request.sender.take();
                        drop(inflight_request);
                        inflight_requests.remove(&key);
                        if let Some(sender) = sender
                            && sender.send(rpc_packet).is_err()
                        {
                            tracing::warn!(
                                ?key,
                                "RPC response receiver is gone, removing inflight request"
                            );
                        }
                    }
                    Ok(None) => {}
                    Err(err) => {
                        tracing::error!(?err, "Failed to feed packet to merger");
                    }
                }
            }
        });
    }

    /// 取得绑定到目标和服务域的调用接口。
    pub fn scoped_client<F: RpcClientFactory>(
        &self,
        from_peer_id: PeerId,
        to_peer_id: PeerId,
        domain_name: String,
    ) -> F::ClientImpl {
        #[derive(Clone)]
        struct HandlerImpl<F> {
            domain_name: String,
            from_peer_id: PeerId,
            to_peer_id: PeerId,
            zc_packet_sender: MpscTunnelSender,
            inflight_requests: InflightRequestTable,
            peer_info: PeerInfoTable,
            metrics: Option<ArcRpcMetrics>,
            _phan: PhantomData<F>,
        }

        impl<F: RpcClientFactory> HandlerImpl<F> {
            async fn do_rpc(
                &self,
                packets: Vec<crate::packet::ZCPacket>,
                rx: RpcPacketReceiver,
            ) -> Result<RpcPacket> {
                self.zc_packet_sender
                    .send(crate::packet::ZCPacket::batch(packets))
                    .await?;

                Ok(rx.await.map_err(|_| TunnelError::Shutdown)?)
            }
        }

        #[async_trait::async_trait]
        impl<F: RpcClientFactory> Handler for HandlerImpl<F> {
            type Descriptor = F::Descriptor;
            type Controller = F::Controller;

            async fn call(
                &self,
                mut ctrl: Self::Controller,
                method: <Self::Descriptor as ServiceDescriptor>::Method,
                input: Bytes,
            ) -> Result<Bytes> {
                let start_time = crate::foundation::time::Instant::now();
                let transaction_id = CUR_TID.fetch_add(1, Ordering::Relaxed);
                let (tx, rx) = oneshot::channel();
                let key = InflightRequestKey {
                    from_peer_id: self.from_peer_id,
                    to_peer_id: self.to_peer_id,
                    transaction_id,
                };
                let desc = self.service_descriptor();
                let labels = self.metrics.as_ref().map(|_| RpcMetricLabels {
                    network_name: self.domain_name.clone(),
                    src_peer_id: self.from_peer_id,
                    dst_peer_id: self.to_peer_id,
                    service_name: desc.name().to_string(),
                    method_name: method.name().to_string(),
                });

                self.inflight_requests.insert(
                    key.clone(),
                    InflightRequest {
                        sender: Some(tx),
                        merger: PacketMerger::new(),
                        start_time,
                    },
                );
                let _cleanup = InflightCleanup {
                    table: self.inflight_requests.clone(),
                    key: key.clone(),
                };

                if let (Some(metrics), Some(labels)) = (&self.metrics, &labels) {
                    metrics.client_tx(labels);
                }

                let rpc_desc = RpcDescriptor {
                    domain_name: self.domain_name.clone(),
                    proto_name: desc.proto_name().to_string(),
                    service_name: desc.name().to_string(),
                    method_index: method.index() as u32,
                };

                let rpc_req = RpcRequest {
                    request: if let Some(raw_input) = ctrl.get_raw_input() {
                        raw_input.into()
                    } else {
                        input.into()
                    },
                    timeout_ms: ctrl.timeout_ms(),
                    ..Default::default()
                };

                let peer_info = self
                    .peer_info
                    .get(&self.to_peer_id)
                    .map(|v| v.clone())
                    .unwrap_or_default();
                let raw_req = rpc_req.encode_to_vec();
                let (buf, c_algo) =
                    match compress_packet(peer_info.compression_info.accepted_algo(), &raw_req)
                        .await
                    {
                        Ok(res) => res,
                        Err(err) => {
                            tracing::warn!(
                                ?err,
                                "RPC request compression failed, sending uncompressed"
                            );
                            (raw_req, crate::proto::common::CompressionAlgoPb::None)
                        }
                    };

                let packets = try_build_rpc_packet(BuildRpcPacketArgs {
                    from_peer: self.from_peer_id,
                    to_peer: self.to_peer_id,
                    rpc_desc,
                    transaction_id,
                    is_req: true,
                    content: &buf,
                    trace_id: ctrl.trace_id(),
                    compression_info: RpcCompressionInfo {
                        algo: c_algo.into(),
                        accepted_algo: accepted_compression_algo().into(),
                    },
                })
                .map_err(|error| Error::MalformatRpcPacket(error.to_string()))?;
                let timeout_dur = std::time::Duration::from_millis(ctrl.timeout_ms() as u64);
                let rpc_ret = timeout(timeout_dur, self.do_rpc(packets, rx)).await;
                let rpc_packet = match rpc_ret {
                    Ok(Ok(packet)) => packet,
                    Ok(Err(err)) => {
                        if let (Some(metrics), Some(labels)) = (&self.metrics, &labels) {
                            metrics.client_error(
                                labels,
                                Some(format!("{:?}", err)),
                                start_time.elapsed().as_millis() as u64,
                            );
                        }
                        return Err(err);
                    }
                    Err(err) => {
                        let err = Error::from(err);
                        if let (Some(metrics), Some(labels)) = (&self.metrics, &labels) {
                            metrics.client_error(
                                labels,
                                Some(format!("{:?}", err)),
                                start_time.elapsed().as_millis() as u64,
                            );
                        }
                        return Err(err);
                    }
                };

                if let Some(compression_info) = rpc_packet.compression_info {
                    self.peer_info.insert(
                        self.to_peer_id,
                        PeerInfo {
                            peer_id: self.to_peer_id,
                            compression_info,
                            last_active: Some(crate::foundation::time::Instant::now()),
                        },
                    );
                }
                debug_assert_eq!(rpc_packet.transaction_id, transaction_id);
                let body = decode_rpc_body(rpc_packet.compression_info, rpc_packet.body).await?;
                let rpc_resp = RpcResponse::decode(Bytes::from(body))?;

                if let Some(err) = &rpc_resp.error {
                    if let (Some(metrics), Some(labels)) = (&self.metrics, &labels) {
                        metrics.client_error(
                            labels,
                            Some(format!("{:?}", err.error_kind)),
                            start_time.elapsed().as_millis() as u64,
                        );
                    }
                    return Err(err.into());
                }

                let raw_output = Bytes::from(rpc_resp.response);
                ctrl.set_raw_output(raw_output.clone());

                if let (Some(metrics), Some(labels)) = (&self.metrics, &labels) {
                    metrics.client_rx(labels, start_time.elapsed().as_millis() as u64);
                }

                Ok(raw_output)
            }
        }

        F::new(HandlerImpl::<F> {
            domain_name,
            from_peer_id,
            to_peer_id,
            zc_packet_sender: self.mpsc.lock().get_sink(),
            inflight_requests: self.inflight_requests.clone(),
            peer_info: self.peer_info.clone(),
            metrics: self.metrics.clone(),
            _phan: PhantomData,
        })
    }

    /// 停止客户端后台任务。
    pub async fn stop(&self) {
        self.transport.lock().close();
        let mut tasks = {
            let mut task_slot = self.tasks.lock();
            std::mem::replace(&mut *task_slot, JoinSet::new())
        };
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
}

#[cfg(any(test, feature = "test-utils"))]
mod test_utils {
    use super::{Client, PeerInfoTable};

    impl Client {
        #[doc(hidden)]
        pub fn inflight_count(&self) -> usize {
            self.inflight_requests.len()
        }

        #[doc(hidden)]
        pub fn peer_info_table(&self) -> PeerInfoTable {
            self.peer_info.clone()
        }
    }
}
