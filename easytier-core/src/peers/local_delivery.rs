//! 将本地数据包解码、计量并交给注册的入站过滤器。
use crate::{
    foundation::stats::CounterHandle,
    packet::{ZCPacket, compressor::DefaultCompressor},
    peers::{
        PeerPacketFilterResult,
        acl::AclFilter,
        context::PeerSettings,
        pipeline::{PeerPacketPipeline, PeerPipelineEntry},
        route::ArcRoute,
        traffic_metrics::TrafficMetricRecorder,
    },
    tunnel::{
        encrypt::Encryptor,
        rx_stage::{RxCheck, RxResult, RxSink, RxStage, in_place},
    },
};
use arc_swap::cache::Cache;
use futures::{Stream, TryStreamExt, stream};
use std::{convert::Infallible, sync::Arc};

type PipelineCache<'a> =
    Cache<&'a arc_swap::ArcSwap<Vec<PeerPipelineEntry>>, Arc<Vec<PeerPipelineEntry>>>;

pub(super) struct WorkerPipeline<'a> {
    pipeline: &'a PeerPacketPipeline,
    cached: Option<PipelineCache<'a>>,
}

impl<'a> WorkerPipeline<'a> {
    pub(super) fn new(pipeline: &'a PeerPacketPipeline) -> Self {
        Self {
            pipeline,
            cached: None,
        }
    }

    fn entries(&mut self) -> &[PeerPipelineEntry] {
        self.cached
            .get_or_insert_with(|| Cache::new(self.pipeline.as_ref()))
            .load()
    }
}

pub(super) struct LocalPacketDelivery {
    pub(super) decryptor: Option<Arc<dyn Encryptor>>,
    pub(super) pipeline: PeerPacketPipeline,
    pub(super) acl_filter: Arc<AclFilter>,
    pub(super) settings: Arc<PeerSettings>,
    pub(super) route: ArcRoute,
    pub(super) traffic_metrics: Arc<TrafficMetricRecorder>,
    pub(super) self_rx_bytes: CounterHandle,
    pub(super) self_rx_packets: CounterHandle,
    pub(super) compress_rx_bytes_before: CounterHandle,
    pub(super) compress_rx_bytes_after: CounterHandle,
}

// 本机消费才拆批，每个成员在任何解密操作之前记录线上长度。
pub(super) struct LocalPacket {
    pub(super) packet: ZCPacket,
    wire_len: u64,
}

impl LocalPacket {
    pub(super) fn new(packet: ZCPacket) -> Self {
        Self {
            wire_len: packet.buf_len() as u64,
            packet,
        }
    }
}

impl RxSink<LocalPacket> for WorkerPipeline<'_> {
    type Error = Infallible;

    fn idle(&mut self) {
        self.cached = None;
    }

    async fn consume(&mut self, item: LocalPacket) -> Result<(), Infallible> {
        let packet = item.packet;
        tracing::trace!(?packet, "try_process_packet_from_peer");
        process_peer_packet(self.entries(), packet).await;
        Ok(())
    }
}

struct RecordReceived<'a>(&'a LocalPacketDelivery);

impl RxCheck<LocalPacket> for RecordReceived<'_> {
    async fn check(&self, local: &mut LocalPacket) -> bool {
        let header = local.packet.peer_manager_header().unwrap();
        self.0.self_rx_bytes.add(local.wire_len);
        self.0.self_rx_packets.inc();
        self.0
            .traffic_metrics
            .record_rx(
                header.from_peer_id.get(),
                header.packet_type,
                local.wire_len,
            )
            .await;
        self.0.compress_rx_bytes_before.add(local.wire_len);
        true
    }
}

impl LocalPacketDelivery {
    fn checks(
        &self,
    ) -> impl RxCheck<LocalPacket> + RxStage<Input = LocalPacket, Output = LocalPacket> + '_ {
        let decrypt = in_place(|local: &mut LocalPacket| {
            if let Some(decryptor) = &self.decryptor
                && let Err(err) = decryptor.decrypt(&mut local.packet)
            {
                tracing::error!(?err, "decrypt failed");
                return false;
            }
            true
        });
        let decompress = in_place(|local: &mut LocalPacket| {
            if let Err(err) = DefaultCompressor::decompress_packet(&mut local.packet) {
                tracing::error!(?err, "decompress failed");
                return false;
            }
            self.compress_rx_bytes_after
                .add(local.packet.buf_len() as u64);
            true
        });
        let acl = in_place(|local: &mut LocalPacket| {
            self.acl_filter.process_packet_with_acl(
                &local.packet,
                true,
                || self.settings.ipv4().map(|x| x.address()),
                |dst| self.settings.is_ip_local_ipv6(&dst),
                self.route.as_ref(),
            )
        });

        decrypt
            .then(in_place(RecordReceived(self)))
            .then(decompress)
            .then(acl)
    }

    pub(super) fn worker(&self) -> impl RxSink<LocalPacket, Error = Infallible> + Send + '_ {
        self.checks()
            .finish_with(WorkerPipeline::new(&self.pipeline))
    }
}

// 已确定在本机消费的流可以直接接入这组检查，路由和队列使用已取出的成员。
impl RxStage for &LocalPacketDelivery {
    type Input = ZCPacket;
    type Output = ZCPacket;

    fn bind(
        self,
        input: impl Stream<Item = RxResult<ZCPacket>> + Send,
    ) -> impl Stream<Item = RxResult<ZCPacket>> + Send {
        let members = input
            .map_ok(|batch| {
                stream::iter(
                    batch
                        .into_batch()
                        .map(|packet| Ok(LocalPacket::new(packet))),
                )
            })
            .try_flatten();
        in_place(self.checks())
            .bind(members)
            .map_ok(|local| local.packet)
    }
}

async fn process_peer_packet(pipelines: &[PeerPipelineEntry], packet: ZCPacket) {
    let mut first = Some((packet, pipelines.len()));
    // 单包路径不分配此队列。
    let mut pending = Vec::new();
    'packets: while let Some((mut packet, next)) = first.take().or_else(|| pending.pop()) {
        for (index, pipeline) in pipelines[..next].iter().enumerate().rev() {
            let Some(filter) = pipeline.filter_if_active() else {
                continue;
            };
            match filter.try_process_packet_from_peer(packet).await {
                PeerPacketFilterResult::Consumed => continue 'packets,
                PeerPacketFilterResult::Pass(next) => packet = next,
                PeerPacketFilterResult::PassBatch(packets) => {
                    // 每个包从产生它的过滤器之后继续处理。
                    pending.extend(packets.into_iter().rev().map(|packet| (packet, index)));
                    continue 'packets;
                }
            }
        }
        tracing::error!(?packet, "unhandled packet");
    }
}
