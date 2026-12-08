//! 将本地数据包解码、计量并交给注册的入站过滤器。
use std::sync::Arc;

use arc_swap::cache::Cache;

use crate::{
    foundation::stats::CounterHandle,
    packet::{ZCPacket, compressor::DefaultCompressor},
    peers::{
        FilterSyncMode, PeerPacketFilterResult,
        acl::AclFilter,
        context::PeerSettings,
        pipeline::{PeerPacketPipeline, PeerPipelineEntry},
        route::ArcRoute,
        traffic_metrics::TrafficMetricRecorder,
    },
    tunnel::encrypt::Encryptor,
};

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

    pub(super) async fn deliver(&mut self, packet: ZCPacket) {
        tracing::trace!(?packet, "try_process_packet_from_peer");
        process_peer_packet(self.entries(), packet).await;
    }

    pub(super) fn on_idle(&mut self) {
        self.cached = None;
    }

    pub(super) fn has_cache(&self) -> bool {
        self.cached.is_some()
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

/// 本地入站交付工作器，持有当前任务的管线快照缓存，按固定顺序执行解密、计量、解压、ACL 与管线投递。
pub(super) struct LocalDeliveryWorker<'a> {
    delivery: &'a LocalPacketDelivery,
    pipeline: WorkerPipeline<'a>,
}

impl<'a> LocalDeliveryWorker<'a> {
    pub(super) async fn deliver(&mut self, mut local: LocalPacket) {
        if let Some(decryptor) = &self.delivery.decryptor
            && let Err(err) = decryptor.decrypt(&mut local.packet)
        {
            tracing::error!(?err, "decrypt failed");
            return;
        }

        let Some(header) = local.packet.peer_manager_header() else {
            tracing::error!(packet = ?local.packet, "cannot decode peer manager header");
            return;
        };
        self.delivery.self_rx_bytes.add(local.wire_len);
        self.delivery.self_rx_packets.inc();
        self.delivery
            .traffic_metrics
            .record_rx(
                header.from_peer_id.get(),
                header.packet_type,
                local.wire_len,
            )
            .await;
        self.delivery.compress_rx_bytes_before.add(local.wire_len);

        if let Err(err) = DefaultCompressor::decompress_packet(&mut local.packet) {
            tracing::error!(?err, "decompress failed");
            return;
        }
        self.delivery
            .compress_rx_bytes_after
            .add(local.packet.buf_len() as u64);

        if !self.delivery.acl_filter.process_packet_with_acl(
            &local.packet,
            true,
            || self.delivery.settings.ipv4().map(|x| x.address()),
            |dst| self.delivery.settings.is_ip_local_ipv6(&dst),
            self.delivery.route.as_ref(),
        ) {
            return;
        }

        if local
            .packet
            .peer_manager_header()
            .is_some_and(|hdr| hdr.packet_type == crate::packet::PacketType::Data as u8)
        {
            let overlay_mtu = self.delivery.settings.effective_overlay_mtu();
            crate::packet::mss::clamp_tcp_mss_in_place(local.packet.mut_payload(), overlay_mtu);
        }

        self.pipeline.deliver(local.packet).await;
    }

    pub(super) fn on_idle(&mut self) {
        self.pipeline.on_idle();
    }

    pub(super) fn has_cache(&self) -> bool {
        self.pipeline.has_cache()
    }
}

impl LocalPacketDelivery {
    pub(super) fn worker(&self) -> LocalDeliveryWorker<'_> {
        LocalDeliveryWorker {
            delivery: self,
            pipeline: WorkerPipeline::new(&self.pipeline),
        }
    }
}

async fn process_peer_packet(pipelines: &[PeerPipelineEntry], packet: ZCPacket) {
    let mut first = Some((packet, pipelines.len()));
    // 单包路径不分配此队列。
    let mut pending = Vec::new();
    'packets: while let Some((mut packet, next)) = first.take().or_else(|| pending.pop()) {
        for index in (0..next).rev() {
            let pipeline = &pipelines[index];
            let Some(filter) = pipeline.filter_if_active() else {
                continue;
            };
            let result = match pipeline.sync_mode() {
                FilterSyncMode::Async => filter.try_process_packet_from_peer(packet).await,
                FilterSyncMode::SkipCheck => {
                    if filter.should_skip_peer_packet(&packet) {
                        continue;
                    }
                    filter.try_process_packet_from_peer(packet).await
                }
                FilterSyncMode::SyncOnly => filter.process_peer_packet_sync(packet),
            };
            match result {
                PeerPacketFilterResult::Consumed => continue 'packets,
                PeerPacketFilterResult::Pass(next) => packet = next,
                #[cfg(any(feature = "proxy-smoltcp-stack", test))]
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
