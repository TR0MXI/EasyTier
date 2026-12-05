//! 将本地数据包解码、计量并交给注册的入站过滤器。
use crate::{
    foundation::stats::CounterHandle,
    packet::{
        ZCPacket,
        compressor::{Compressor as _, DefaultCompressor},
    },
    peers::{
        PeerPacketFilterResult,
        acl::AclFilter,
        context::PeerSettings,
        pipeline::{PeerPacketPipeline, PeerPipelineEntry},
        route::ArcRoute,
        traffic_metrics::TrafficMetricRecorder,
    },
    tunnel::encrypt::Encryptor,
};
use arc_swap::cache::Cache;
use std::sync::Arc;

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

    pub(super) fn entries(&mut self) -> &[PeerPipelineEntry] {
        self.cached
            .get_or_insert_with(|| Cache::new(self.pipeline.as_ref()))
            .load()
    }

    // 空闲队列及时释放已注销服务。连续收包时只检查发布的指针。
    pub(super) fn release(&mut self) {
        self.cached = None;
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

impl LocalPacketDelivery {
    pub(super) async fn deliver(
        &self,
        mut ret: ZCPacket,
        buf_len: usize,
        worker: &mut WorkerPipeline<'_>,
    ) {
        let header = ret.peer_manager_header().unwrap();
        let packet_type = header.packet_type;
        let from_peer_id = header.from_peer_id.get();
        if let Some(decryptor) = &self.decryptor
            && let Err(err) = decryptor.decrypt(&mut ret)
        {
            tracing::error!(?err, "decrypt failed");
            return;
        }
        self.self_rx_bytes.add(buf_len as u64);
        self.self_rx_packets.inc();
        self.traffic_metrics
            .record_rx(from_peer_id, packet_type, buf_len as u64)
            .await;
        self.compress_rx_bytes_before.add(buf_len as u64);

        let compressor = DefaultCompressor {};
        if let Err(e) = compressor.decompress(&mut ret).await {
            tracing::error!(?e, "decompress failed");
            return;
        }

        self.compress_rx_bytes_after.add(ret.buf_len() as u64);

        if !self.acl_filter.process_packet_with_acl(
            &ret,
            true,
            self.settings.ipv4().map(|x| x.address()),
            |dst| self.settings.is_ip_local_ipv6(&dst),
            self.route.as_ref(),
        ) {
            return;
        }

        tracing::trace!(?ret, "try_process_packet_from_peer");
        process_peer_packet(worker.entries(), ret).await;
    }
}

pub(super) async fn process_peer_packet(pipelines: &[PeerPipelineEntry], packet: ZCPacket) {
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
