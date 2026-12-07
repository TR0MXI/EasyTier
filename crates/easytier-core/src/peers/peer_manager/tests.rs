use super::admission::check_resolved_remote_addr_not_from_virtual_network;
use super::inbound::{is_relay_data_zc_packet, should_drop_relay_data};
use crate::events::{CoreEvent, CoreEventSink};
use crate::{
    config::{PeerConnId, PeerConnectionOrigin},
    peers::error::Error,
};
use crate::{packet::traffic::is_relay_data_packet_type, peers::PeerPacketIngress};
use crate::{peers::conn::peer_conn::PeerConn, proto::common::Url as ProtoUrl};
use std::net::Ipv4Addr;
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use tokio::sync::mpsc;
use url::Url;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use x25519_dalek::{PublicKey, StaticSecret};

use super::*;
use crate::peers::local_delivery::WorkerPipeline;
use crate::peers::{context::PeerStunInfoSource, public_ipv6::CorePublicIpv6Runtime};
use crate::{
    config::EncryptionAlgorithm,
    config::peers::HostRoutingPolicy,
    config::runtime::CoreRuntimeConfig,
    config::{CoreConfig, NetworkIdentity, NodeConfig, ProxyNetworkConfig},
    host::packet::{HostPacketSender, host_packet_channel},
    proto::common::{PeerFeatureFlag, StunInfo},
    tunnel::encrypt::algorithm_is_available,
};

use crate::config::peers::{PeerRuntimeConfig, PeerRuntimeSnapshot};

impl PeerNetworkConfig {
    pub(crate) fn for_test(runtime: PeerRuntimeConfig) -> Self {
        let mut config = Self::new(runtime);
        if !algorithm_is_available(EncryptionAlgorithm::AesGcm) {
            let algorithm = if algorithm_is_available(EncryptionAlgorithm::ChaCha20) {
                EncryptionAlgorithm::ChaCha20
            } else {
                EncryptionAlgorithm::Xor
            }
            .to_string();
            config.snapshot.flags.encryption_algorithm = algorithm.clone();
            config.foreign_context_default_flags.encryption_algorithm = algorithm;
        }
        config
    }
}

impl PeerManagerCore {
    pub(crate) fn new_portable_for_test(
        config: PeerNetworkConfig,
        nic_channel: HostPacketSender,
    ) -> anyhow::Result<Self> {
        let runtime_config = CoreRuntimeConfigStore::new(
            CoreRuntimeConfig::default(),
            Arc::new(config.snapshot.clone()),
        );
        let public_ipv6_runtime =
            CorePublicIpv6Runtime::new(runtime_config.clone(), Arc::new(()), Arc::new(()));
        let stun_info_source = Arc::new(RuntimeConfigStunInfoSource(runtime_config.clone()));
        Self::new(
            config,
            Vec::new(),
            runtime_config,
            CorePeerContextAdapters {
                stun_info_source: Some(stun_info_source),
                events: Arc::new(()),
                credential_storage: None,
                aead_factory: None,
            },
            nic_channel,
            public_ipv6_runtime,
            Arc::new(()),
        )
    }
}

#[tokio::test]
async fn direct_and_routed_data_reach_the_same_host_receiver() {
    use crate::tunnel::ring::create_ring_tunnel_pair;

    let mut config = PeerNetworkConfig::for_test(portable_runtime_config("host-ingress"));
    config.snapshot.flags.enable_encryption = false;
    config.snapshot.flags.disable_relay_data = true;
    let (host_tx, mut host_rx) = host_packet_channel();
    let core = PeerManagerCore::new_portable_for_test(config, host_tx).unwrap();
    let local_id = core.my_peer_id();
    let remote_id = local_id ^ 1;
    let (left, right) = create_ring_tunnel_pair();
    let mut local = PeerConn::new(
        local_id,
        core.context.clone(),
        left,
        core.peer_session_store.clone(),
    );
    let mut remote = PeerConn::new(
        remote_id,
        core.context.clone(),
        right,
        Arc::new(PeerSessionStore::new()),
    );

    tokio::time::timeout(Duration::from_secs(5), async {
        let (a, b) = tokio::join!(
            local.do_handshake_as_client(),
            remote.do_handshake_as_server_ext(|_, _| Ok(()))
        );
        a.unwrap();
        b.unwrap();
        core.peers.add_new_peer_conn(local).await.unwrap();
        core.run().await.unwrap();
        // 直达包使用对端 FIFO，已经转发过的包进入通用队列。
        for hops in [1, 2] {
            let mut payload = [0; 21];
            payload[0] = 0x45;
            payload[2..4].copy_from_slice(&21u16.to_be_bytes());
            payload[20] = hops;
            let mut packet = ZCPacket::new_with_payload(&payload);
            packet.fill_peer_manager_hdr(remote_id, local_id, PacketType::Data as u8);
            packet.mut_peer_manager_header().unwrap().forward_counter = hops;
            remote.send_msg(packet).await.unwrap();
            assert_eq!(host_rx.recv().await.unwrap().payload(), &payload);
        }
        core.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn routed_batch_drops_only_the_invalid_compressed_member() {
    use crate::foundation::stats::{LabelSet, LabelType, MetricName};
    let mut config = PeerNetworkConfig::for_test(portable_runtime_config("local-batch"));
    config.snapshot.flags.enable_encryption = true;
    let (host_tx, mut host_rx) = host_packet_channel();
    let core = PeerManagerCore::new_portable_for_test(config, host_tx).unwrap();
    let (local_id, remote_id) = (core.my_peer_id(), core.my_peer_id() ^ 1);
    let batch = ZCPacket::batch(
        (1..=32)
            .map(|seq| {
                let mut bytes = [0; 21];
                bytes[0] = 0x45;
                bytes[2..4].copy_from_slice(&21u16.to_be_bytes());
                bytes[20] = seq;
                let mut packet = ZCPacket::new_with_payload(&bytes);
                packet.fill_peer_manager_hdr(remote_id, local_id, PacketType::Data as u8);
                if seq == 7 {
                    packet
                        .mut_peer_manager_header()
                        .unwrap()
                        .set_compressed(true);
                }
                core.encoding.encryptor.encrypt(&mut packet).unwrap();
                packet
            })
            .collect(),
    );
    let wire_bytes = batch.batch_buf_len() as u64;
    let rx_bytes = core.context.traffic.stats_manager().get_counter(
        MetricName::TrafficBytesSelfRx,
        LabelSet::new().with_label_type(LabelType::NetworkName(core.network_name.clone())),
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        core.run().await.unwrap();
        core.peers.send_msg_directly(batch, local_id).await.unwrap();
        for seq in (1..=32).filter(|seq| *seq != 7) {
            assert_eq!(host_rx.recv().await.unwrap().payload()[20], seq);
        }
        assert_eq!(rx_bytes.get(), wire_bytes);
        core.stop().await;
    })
    .await
    .unwrap();
}

#[cfg(not(target_os = "wasi"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocked_peer_preserves_order_and_another_peer_keeps_running() {
    use tokio::sync::Notify;

    struct Gate {
        entered: Arc<Notify>,
        resume: Arc<Notify>,
        delivered: mpsc::UnboundedSender<(PeerId, u8)>,
    }

    #[async_trait::async_trait]
    impl PeerPacketFilter for Gate {
        async fn try_process_packet_from_peer(&self, packet: ZCPacket) -> PeerPacketFilterResult {
            let hdr = packet.peer_manager_header().unwrap();
            if hdr.packet_type != PacketType::Data as u8 {
                return PeerPacketFilterResult::Pass(packet);
            }
            let peer_id = hdr.from_peer_id.get();
            let seq = packet.payload()[20];
            if peer_id == 2 && seq == 0 {
                self.entered.notify_one();
                self.resume.notified().await;
            }
            self.delivered.send((peer_id, seq)).unwrap();
            PeerPacketFilterResult::Consumed
        }
    }

    let mut config = PeerNetworkConfig::for_test(portable_runtime_config("peer-rx-order"));
    config.snapshot.flags.enable_encryption = false;
    let core = build_portable_config_for_test(config).unwrap();
    let slow_queue = core.data_workers.open_queue();
    let slow = &slow_queue.sender;
    let entered = Arc::new(Notify::new());
    let resume = Arc::new(Notify::new());
    let (delivered, mut received) = mpsc::unbounded_channel();
    core.add_packet_process_pipeline(Box::new(Gate {
        entered: entered.clone(),
        resume: resume.clone(),
        delivered,
    }))
    .await;

    let packet = |peer_id, seq| {
        let mut bytes = [0; 21];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&21u16.to_be_bytes());
        bytes[20] = seq;
        let mut packet = ZCPacket::new_with_payload(&bytes);
        packet.fill_peer_manager_hdr(peer_id, core.my_peer_id(), PacketType::Data as u8);
        packet
    };

    tokio::time::timeout(Duration::from_secs(5), async {
        slow.send(packet(2, 0)).await.unwrap();
        core.start_peer_recv();
        entered.notified().await;
        let fast_queue = core.data_workers.open_queue();
        let fast = &fast_queue.sender;

        let capacity = u8::try_from(slow.max_capacity()).unwrap();
        for seq in 1..=capacity {
            slow.send(packet(2, seq)).await.unwrap();
        }
        let mut pending = Box::pin(slow.send(packet(2, capacity + 1)));
        assert!(futures::poll!(&mut pending).is_pending());
        fast.send(packet(4, 99)).await.unwrap();
        assert_eq!(received.recv().await, Some((4, 99)));
        resume.notify_one();
        pending.await.unwrap();
        for expected in 0..=capacity + 1 {
            assert_eq!(received.recv().await, Some((2, expected)));
        }

        slow.send(packet(2, 0)).await.unwrap();
        entered.notified().await;
        for seq in 1..=capacity {
            slow.send(packet(2, seq)).await.unwrap();
        }
        let mut blocked = Box::pin(slow.send(packet(2, 42)));
        assert!(futures::poll!(&mut blocked).is_pending());
        core.stop().await;
        assert_eq!(blocked.await.unwrap_err().0.payload()[20], 42);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dropping_manager_closes_peer_queue_with_live_sender() {
    let core = build_portable_for_test(portable_runtime_config("peer-rx-drop")).unwrap();
    let queue = core.data_workers.open_queue();
    core.start_peer_recv();
    drop(core);
    tokio::time::timeout(Duration::from_secs(5), queue.sender.closed())
        .await
        .unwrap();
}

#[tokio::test]
async fn packet_batches_resume_at_next_filter_in_order() {
    struct Filter {
        stage: u8,
        seen: Arc<std::sync::Mutex<Vec<(u8, u8)>>>,
    }
    #[async_trait::async_trait]
    impl PeerPacketFilter for Filter {
        async fn try_process_packet_from_peer(&self, packet: ZCPacket) -> PeerPacketFilterResult {
            self.seen
                .lock()
                .unwrap()
                .push((self.stage, packet.payload()[0]));
            match self.stage {
                0 => PeerPacketFilterResult::Consumed,
                1 | 2 => {
                    let mut extra = packet.clone();
                    extra.mut_payload()[0] += if self.stage == 1 { 10 } else { 1 };
                    PeerPacketFilterResult::PassBatch(vec![packet, extra])
                }
                _ => PeerPacketFilterResult::Pass(packet),
            }
        }
    }
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pipelines = (0..4)
        .map(|stage| {
            pipeline::PeerPipelineEntry::permanent(Arc::new(Filter {
                stage,
                seen: seen.clone(),
            }))
        })
        .collect::<Vec<_>>();
    let pipeline = Arc::new(ArcSwap::from_pointee(pipelines));
    WorkerPipeline::new(&pipeline)
        .deliver(ZCPacket::new_with_payload(&[0]))
        .await;
    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            (3, 0),
            (2, 0),
            (1, 0),
            (0, 0),
            (0, 10),
            (1, 1),
            (0, 1),
            (0, 11),
        ]
    );
}

struct RuntimeConfigStunInfoSource(CoreRuntimeConfigStore);

impl PeerStunInfoSource for RuntimeConfigStunInfoSource {
    fn stun_info(&self) -> StunInfo {
        self.0.snapshot().peer.runtime.stun_info.clone()
    }
}

#[derive(Default)]
struct CountingPeerEventSink(AtomicUsize);

impl crate::events::CoreEventSink for CountingPeerEventSink {
    fn emit(&self, _event: crate::events::CoreEvent) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

struct DropCountingNicFilter(Arc<AtomicUsize>);

impl Drop for DropCountingNicFilter {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[async_trait::async_trait]
impl super::super::NicPacketFilter for DropCountingNicFilter {
    async fn try_process_packet_from_nic(&self, data: ZCPacket) -> Option<ZCPacket> {
        Some(data)
    }
}

#[tokio::test]
async fn full_host_packet_queue_does_not_block_peer_packet_processing() {
    let (nic_channel, mut nic_receiver) = mpsc::channel(1);
    nic_channel
        .send(HostPacket::copy_from_payload(b"queued"))
        .await
        .unwrap();
    let processor = NicPacketProcessor { nic_channel };
    let mut packet = ZCPacket::new_with_payload(b"next");
    packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);

    let result = tokio::time::timeout(
        Duration::from_millis(100),
        processor.try_process_packet_from_peer(packet),
    )
    .await;

    assert!(result.is_ok(), "a full host queue blocked the peer router");
    assert!(matches!(result.unwrap(), PeerPacketFilterResult::Consumed));
    assert_eq!(nic_receiver.try_recv().unwrap().payload(), b"queued");
}

#[test]
fn managed_nic_pipeline_removal_preserves_in_flight_snapshot() {
    let drops = Arc::new(AtomicUsize::new(0));
    let pipeline: pipeline::NicPacketPipeline = Arc::new(ArcSwap::from_pointee(Vec::new()));
    let registration =
        pipeline::register(&pipeline, Arc::new(DropCountingNicFilter(drops.clone())));
    let reader = pipeline.load_full();

    registration.close();

    assert!(pipeline.load().is_empty());
    assert_eq!(drops.load(Ordering::Relaxed), 0);

    drop(reader);
    assert_eq!(drops.load(Ordering::Relaxed), 1);
}

#[test]
fn managed_pipeline_guard_releases_filter_without_a_runtime() {
    let drops = Arc::new(AtomicUsize::new(0));
    let pipeline: pipeline::NicPacketPipeline = Arc::new(ArcSwap::from_pointee(Vec::new()));
    let registration =
        pipeline::register(&pipeline, Arc::new(DropCountingNicFilter(drops.clone())));

    drop(registration);

    assert!(pipeline.load().is_empty());
    assert_eq!(drops.load(Ordering::Relaxed), 1);
}

fn portable_runtime_config(network_name: &str) -> PeerRuntimeConfig {
    PeerRuntimeConfig {
        core: CoreConfig {
            node: NodeConfig {
                peer_id: None,
                network_name: network_name.to_owned(),
                ..Default::default()
            },
            ..Default::default()
        },
        network_identity: NetworkIdentity {
            network_name: network_name.to_owned(),
            network_secret: Some("secret".to_owned()),
            network_secret_digest: None,
        },
        stun_info: StunInfo::default(),
        feature_flags: PeerFeatureFlag::default(),
        secure_mode: None,
        host_routing: HostRoutingPolicy::default(),
    }
}

fn credential_secure_mode() -> crate::proto::common::SecureModeConfig {
    let private = StaticSecret::from([7; 32]);
    let public = PublicKey::from(&private);
    crate::proto::common::SecureModeConfig {
        enabled: true,
        local_private_key: Some(BASE64_STANDARD.encode(private.as_bytes())),
        local_public_key: Some(BASE64_STANDARD.encode(public.as_bytes())),
    }
}

fn build_portable_for_test(runtime: PeerRuntimeConfig) -> anyhow::Result<PeerManagerCore> {
    build_portable_config_for_test(PeerNetworkConfig::for_test(runtime))
}

fn build_portable_config_for_test(config: PeerNetworkConfig) -> anyhow::Result<PeerManagerCore> {
    let (packet_tx, _packet_rx) = host_packet_channel();
    PeerManagerCore::new_portable_for_test(config, packet_tx)
}

#[tokio::test]
async fn portable_peer_manager_builds_and_stops_from_normalized_config() {
    let runtime = portable_runtime_config("portable-net");
    let core = build_portable_for_test(runtime).unwrap();

    assert_eq!(core.context.settings.network_name(), "portable-net");
    assert_ne!(core.context.settings.instance_id(), uuid::Uuid::nil());
    assert_eq!(core.encoding.data_compress_algo, CompressorAlgo::None);
    assert!(core.list_foreign_network_infos(false).await.is_empty());

    core.run().await.unwrap();
    let route = core.route_algo_inst.ospf_route().unwrap();
    assert!(route.task_count() > 0);
    assert!(!core.stats_manager().cleanup_task_is_stopped());
    assert!(core.acl_filter.cleanup_task_is_stopped());
    core.acl_filter
        .reload_rules(Some(&easytier_proto::acl::Acl::default()));
    assert!(!core.acl_filter.cleanup_task_is_stopped());
    core.clear_resources().await;
    assert_eq!(route.task_count(), 0);
    assert!(core.stats_manager().cleanup_task_is_stopped());
    assert!(core.acl_filter.cleanup_task_is_stopped());
    assert!(core.foreign_network_manager.is_stopped_for_test().await);
    assert!(
        !core
            .foreign_network_manager
            .admission_is_open_for_test()
            .await
    );
}
#[tokio::test]
async fn runtime_updates_retain_manager_owned_peer_identity() {
    let core = build_portable_for_test(portable_runtime_config("portable-net")).unwrap();
    let current = core.runtime_config.snapshot();
    let expected_peer_id = core.my_peer_id();
    let expected_instance_id = current.peer.runtime.core.node.instance_id;
    let mut next = current.as_ref().clone();
    let next_peer = Arc::make_mut(&mut next.peer);
    next_peer.runtime.core.node.peer_id = Some(expected_peer_id.wrapping_add(1));
    next_peer.runtime.core.node.instance_id = Some([1; 16]);
    let submitted = next.peer.clone();

    let published = core.update_runtime_config(next).await.unwrap();

    assert_eq!(
        published.peer.runtime.core.node.peer_id,
        Some(expected_peer_id)
    );
    assert_eq!(
        published.peer.runtime.core.node.instance_id,
        expected_instance_id
    );
    assert_eq!(
        submitted.runtime.core.node.peer_id,
        Some(expected_peer_id.wrapping_add(1))
    );
    assert_eq!(submitted.runtime.core.node.instance_id, Some([1; 16]));
    core.clear_resources().await;
}

#[cfg(not(feature = "zstd"))]
#[tokio::test]
async fn portable_peer_manager_rejects_requested_unavailable_zstd() {
    let mut config = PeerNetworkConfig::for_test(portable_runtime_config("portable-net"));
    config.snapshot.flags.data_compress_algo = crate::proto::common::CompressionAlgoPb::Zstd.into();

    let error = build_portable_config_for_test(config).err().unwrap();

    assert_eq!(
        error.to_string(),
        "compression algorithm is unavailable in this build: ZstdDefault"
    );
}

#[cfg(not(any(
    feature = "aes-gcm",
    feature = "openssl-crypto",
    feature = "ring-crypto"
)))]
#[tokio::test]
async fn portable_peer_manager_rejects_requested_unavailable_aes() {
    let mut config = PeerNetworkConfig::for_test(portable_runtime_config("portable-net"));
    config.snapshot.flags.enable_encryption = true;
    config.snapshot.flags.encryption_algorithm = "aes-gcm".to_owned();

    let error = build_portable_config_for_test(config).err().unwrap();

    assert_eq!(
        error.to_string(),
        "encryption algorithm is unavailable in this build: aes-gcm"
    );
}

#[tokio::test]
async fn portable_peer_manager_rejects_unknown_encryption_algorithm() {
    let mut config = PeerNetworkConfig::for_test(portable_runtime_config("portable-net"));
    config.snapshot.flags.enable_encryption = true;
    config.snapshot.flags.encryption_algorithm = "rot13".to_owned();

    let error = build_portable_config_for_test(config).err().unwrap();

    assert_eq!(error.to_string(), "invalid encryption algorithm: rot13");
}

#[tokio::test]
async fn unknown_ipv6_has_no_peer_destination() {
    let core = build_portable_for_test(portable_runtime_config("ipv6-net")).unwrap();
    let unknown = "fd00::2".parse().unwrap();

    let (peers, is_self) = core.get_msg_dst_peer_ipv6(&unknown).await;

    assert!(peers.is_empty());
    assert!(!is_self);
}

#[cfg(feature = "aes-gcm")]
#[tokio::test]
async fn proxy_ip_responses_get_flow_keys_without_classifying_fragments_or_wrapped_data() {
    struct CaptureProxyPackets(mpsc::UnboundedSender<ZCPacket>);

    #[async_trait::async_trait]
    impl PeerPacketFilter for CaptureProxyPackets {
        async fn try_process_packet_from_peer(&self, packet: ZCPacket) -> PeerPacketFilterResult {
            let packet_type = packet.peer_manager_header().unwrap().packet_type;
            if [
                PacketType::Data,
                PacketType::KcpSrc,
                PacketType::KcpDst,
                PacketType::QuicSrc,
                PacketType::QuicDst,
            ]
            .iter()
            .any(|kind| *kind as u8 == packet_type)
            {
                self.0.send(packet).unwrap();
                PeerPacketFilterResult::Consumed
            } else {
                PeerPacketFilterResult::Pass(packet)
            }
        }
    }

    let mut config = PeerNetworkConfig::for_test(portable_runtime_config("proxy-flow-key"));
    config.snapshot.flags.enable_encryption = true;
    config.snapshot.flags.encryption_algorithm = "aes-gcm".to_owned();
    let core = build_portable_config_for_test(config).unwrap();
    core.run().await.unwrap();
    let (tx, mut rx) = mpsc::unbounded_channel();
    core.add_packet_process_pipeline(Box::new(CaptureProxyPackets(tx)))
        .await;

    let expected = crate::packet::FlowKey {
        src: ([10, 0, 0, 1], 1234).into(),
        dst: ([10, 0, 0, 2], 5000).into(),
        protocol: 17,
    };
    for (packet_type, fragment_flags, key) in [
        (PacketType::Data, 0u16, Some(expected)),
        (PacketType::Data, 0x2000, None),
        (PacketType::Data, 1, None),
        (PacketType::KcpSrc, 0, None),
        (PacketType::KcpDst, 0, None),
        (PacketType::QuicSrc, 0, None),
        (PacketType::QuicDst, 0, None),
    ] {
        // 故意让封装载荷看起来像 IP 包，以验证包类型检查。
        let mut bytes = vec![0u8; 28];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&28u16.to_be_bytes());
        bytes[6..8].copy_from_slice(&fragment_flags.to_be_bytes());
        bytes[8] = 64;
        bytes[9] = 17;
        bytes[12..16].copy_from_slice(&[10, 0, 0, 1]);
        bytes[20..22].copy_from_slice(&1234u16.to_be_bytes());
        bytes[22..24].copy_from_slice(&5000u16.to_be_bytes());
        bytes[24..26].copy_from_slice(&8u16.to_be_bytes());
        set_packet_destination(&mut bytes, expected.dst.ip());
        let mut packet = ZCPacket::new_with_payload(&bytes);
        packet.fill_peer_manager_hdr(core.my_peer_id(), core.my_peer_id(), packet_type as u8);
        packet.mut_peer_manager_header().unwrap().set_no_proxy(true);
        assert!(packet.flow_key.is_none());
        core.send_msg_for_proxy(packet, core.my_peer_id())
            .await
            .unwrap();
        let received = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received.flow_key, key, "{packet_type:?}/{fragment_flags}");
        assert_eq!(received.payload(), bytes);
    }
    core.clear_resources().await;
}

fn set_packet_destination(packet: &mut [u8], destination: IpAddr) {
    match destination {
        IpAddr::V4(destination) => {
            assert_eq!(packet[0] >> 4, 4);
            packet[16..20].copy_from_slice(&destination.octets());
            packet[10..12].fill(0);
            let mut checksum: u32 = packet[..20]
                .chunks_exact(2)
                .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
                .sum();
            while checksum >> 16 != 0 {
                checksum = (checksum & 0xffff) + (checksum >> 16);
            }
            packet[10..12].copy_from_slice(&(!(checksum as u16)).to_be_bytes());
        }
        IpAddr::V6(destination) => {
            assert_eq!(packet[0] >> 4, 6);
            packet[24..40].copy_from_slice(&destination.octets());
        }
    }
}

struct DestinationRewriteNicFilter(IpAddr);

#[async_trait::async_trait]
impl super::super::NicPacketFilter for DestinationRewriteNicFilter {
    async fn try_process_packet_from_nic(&self, mut packet: ZCPacket) -> Option<ZCPacket> {
        // 将 to_peer_id 留空，让路由器从改写后的 IP 首部选择节点。
        assert_eq!(packet.peer_manager_header().unwrap().to_peer_id.get(), 0);
        set_packet_destination(packet.mut_payload(), self.0);
        Some(packet)
    }
}

async fn check_nic_filter_destination_routing(addresses: [IpAddr; 4]) {
    let [source, original, rewritten, unrouted] = addresses;
    let mut peers = Vec::new();
    let mut receivers = Vec::new();
    for address in [source, original, rewritten] {
        let mut runtime = portable_runtime_config("nic-filter-routing");
        match address {
            IpAddr::V4(ip) => runtime.core.routes.ipv4 = Some(cidr::Ipv4Inet::new(ip, 24).unwrap()),
            IpAddr::V6(ip) => runtime.core.routes.ipv6 = Some(cidr::Ipv6Inet::new(ip, 64).unwrap()),
        }
        let (sender, receiver) = host_packet_channel();
        let peer =
            PeerManagerCore::new_portable_for_test(PeerNetworkConfig::for_test(runtime), sender)
                .unwrap();
        peer.run().await.unwrap();
        peers.push(peer);
        receivers.push(receiver);
    }
    let sender = &peers[0];
    for peer in &peers[1..] {
        let (client, server) = crate::tunnel::ring::create_ring_tunnel_pair();
        let (client_result, server_result) = tokio::join!(
            sender.add_client_tunnel(client),
            peer.add_tunnel_as_server(server),
        );
        client_result.unwrap();
        server_result.unwrap();
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if sender.get_msg_dst_peer(&original).await == (vec![peers[1].my_peer_id()], false)
                && sender.get_msg_dst_peer(&rewritten).await == (vec![peers[2].my_peer_id()], false)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("both destination routes must be ready before sending");
    assert_eq!(
        sender.get_msg_dst_peer(&unrouted).await,
        (Vec::new(), false)
    );
    sender
        .add_nic_packet_process_pipeline(Box::new(DestinationRewriteNicFilter(rewritten)))
        .await;

    // 每种情形只发送一次，分别覆盖误投给现有节点和目的地址无路由时静默丢包。
    for destination in [original, unrouted] {
        let mut payload = match source {
            IpAddr::V4(source) => {
                let mut payload = vec![0u8; 20];
                payload[0] = 0x45;
                payload[2..4].copy_from_slice(&20u16.to_be_bytes());
                payload[8] = 64;
                payload[9] = 253; // 实验协议，无传输层首部。
                payload[12..16].copy_from_slice(&source.octets());
                payload
            }
            IpAddr::V6(source) => {
                let mut payload = vec![0u8; 40];
                payload[0] = 0x60;
                payload[6] = 59; // 无下一首部。
                payload[7] = 64;
                payload[8..24].copy_from_slice(&source.octets());
                payload
            }
        };
        set_packet_destination(&mut payload, destination);
        sender
            .send_msg_by_ip(ZCPacket::new_with_payload(&payload), destination, false)
            .await
            .unwrap();

        let packet = tokio::time::timeout(Duration::from_secs(5), receivers[2].recv())
            .await
            .expect("rewritten destination peer did not receive the packet")
            .unwrap()
            .into_core_packet();
        set_packet_destination(&mut payload, rewritten);
        assert_eq!(packet.payload(), payload);
        let header = packet.peer_manager_header().unwrap();
        assert_eq!(header.from_peer_id.get(), sender.my_peer_id());
        assert_eq!(header.to_peer_id.get(), peers[2].my_peer_id());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), receivers[1].recv())
                .await
                .is_err(),
            "packet reached the old destination"
        );
    }

    for peer in &peers {
        peer.clear_resources().await;
    }
}

#[tokio::test]
async fn nic_filter_rewritten_ipv4_destination_controls_routing() {
    check_nic_filter_destination_routing([
        "10.82.0.1".parse().unwrap(),
        "10.82.0.2".parse().unwrap(),
        "10.82.0.3".parse().unwrap(),
        "10.82.0.99".parse().unwrap(),
    ])
    .await;
}

#[tokio::test]
async fn nic_filter_rewritten_ipv6_destination_controls_routing() {
    check_nic_filter_destination_routing([
        "fd00::1".parse().unwrap(),
        "fd00::2".parse().unwrap(),
        "fd00::3".parse().unwrap(),
        "fd00::99".parse().unwrap(),
    ])
    .await;
}

#[tokio::test]
async fn foreign_network_stop_waits_for_inflight_admission() {
    let core = build_portable_for_test(portable_runtime_config("portable-net")).unwrap();
    let manager = core.foreign_network_manager.clone();
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let admission_manager = manager.clone();
    let admission_entered = entered.clone();
    let admission_release = release.clone();
    let admission = tokio::spawn(async move {
        admission_manager
            .hold_admission_for_test(admission_entered, admission_release)
            .await
    });
    entered.notified().await;

    let stop_manager = manager.clone();
    let stop = tokio::spawn(async move { stop_manager.stop().await });
    tokio::task::yield_now().await;
    assert!(!stop.is_finished());

    release.notify_waiters();
    admission.await.unwrap().unwrap();
    stop.await.unwrap();
    assert!(manager.is_stopped_for_test().await);
    assert!(!manager.admission_is_open_for_test().await);

    core.clear_resources().await;
}

#[tokio::test]
async fn portable_peer_manager_uses_host_context_adapters() {
    let config = PeerNetworkConfig::for_test(portable_runtime_config("portable-net"));
    let runtime_config = CoreRuntimeConfigStore::new(
        CoreRuntimeConfig::default(),
        Arc::new(config.snapshot.clone()),
    );
    let public_ipv6_runtime =
        CorePublicIpv6Runtime::new(runtime_config.clone(), Arc::new(()), Arc::new(()));
    let events = Arc::new(CountingPeerEventSink::default());
    let (packet_tx, _packet_rx) = host_packet_channel();

    let core = PeerManagerCore::new(
        config,
        Vec::new(),
        runtime_config,
        CorePeerContextAdapters {
            stun_info_source: Some(Arc::new(())),
            events: events.clone(),
            credential_storage: None,
            aead_factory: None,
        },
        packet_tx,
        public_ipv6_runtime,
        Arc::new(()),
    )
    .unwrap();

    core.context.events.emit(CoreEvent::PeerAdded(99));
    assert_eq!(events.0.load(Ordering::Relaxed), 1);
    core.clear_resources().await;
}

#[tokio::test]
async fn portable_peer_assembly_preserves_submitted_acl_groups() {
    let mut config = PeerNetworkConfig::for_test(portable_runtime_config("portable-net"));
    let acl = crate::proto::acl::Acl {
        acl_v1: Some(crate::proto::acl::AclV1 {
            chains: Vec::new(),
            group: Some(crate::proto::acl::GroupInfo {
                declares: vec![crate::proto::acl::GroupIdentity {
                    group_name: "ops".to_owned(),
                    group_secret: "ops-secret".to_owned(),
                }],
                members: vec!["ops".to_owned()],
            }),
        }),
    };
    config.snapshot.set_acl_groups(Some(&acl));
    let (packet_tx, _packet_rx) = host_packet_channel();

    let core = PeerManagerCore::new_portable_for_test(config, packet_tx).unwrap();

    let groups = core.context.settings.peer_groups(86);
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].group_name, "ops");
    assert!(groups[0].verify("ops-secret", 86));
    assert_eq!(
        core.context.settings.acl_group_declarations()[0].group_name,
        "ops"
    );
    core.clear_resources().await;
}

#[tokio::test]
async fn credential_peer_policy_sync_excludes_group_material() {
    let mut runtime = portable_runtime_config("portable-net");
    runtime.network_identity.network_secret = None;
    runtime.network_identity.network_secret_digest = None;
    runtime.secure_mode = Some(credential_secure_mode());
    let core = Arc::new(build_portable_for_test(runtime).unwrap());

    let acl = crate::proto::acl::Acl {
        acl_v1: Some(crate::proto::acl::AclV1 {
            chains: Vec::new(),
            group: Some(crate::proto::acl::GroupInfo {
                declares: vec![crate::proto::acl::GroupIdentity {
                    group_name: "ops".to_owned(),
                    group_secret: "ops-secret".to_owned(),
                }],
                members: vec!["ops".to_owned()],
            }),
        }),
    };
    let mut services = CoreRuntimeConfig::default();
    services.acl.acl = Some(acl.clone());
    let mut source_peer = core.runtime_config.snapshot().peer.as_ref().clone();
    source_peer.set_acl_groups(Some(&acl));
    let source = CoreRuntimeConfigStore::new(services, Arc::new(source_peer));

    core.follow_network_policy(source.clone(), vec!["ops".to_owned()])
        .await
        .unwrap();

    let applied = core.runtime_config.snapshot();
    assert!(applied.peer.acl_group_declarations.is_empty());
    assert!(applied.peer.peer_group_memberships.is_empty());
    assert!(
        applied
            .services
            .acl
            .acl
            .as_ref()
            .unwrap()
            .acl_v1
            .as_ref()
            .unwrap()
            .group
            .is_none()
    );

    source.update_services(|services| {
        services.acl.tcp_whitelist = vec!["22".to_owned()];
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let applied = core.runtime_config.snapshot();
            if applied.services.acl.tcp_whitelist == ["22"] {
                assert!(
                    applied
                        .services
                        .acl
                        .acl
                        .as_ref()
                        .unwrap()
                        .acl_v1
                        .as_ref()
                        .unwrap()
                        .group
                        .is_none()
                );
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    core.clear_resources().await;
}

#[tokio::test]
async fn node_snapshot_exposes_normalized_runtime_state() {
    let instance_id = uuid::Uuid::from_u128(0x00112233445566778899aabbccddeeff);
    let mut runtime = portable_runtime_config("portable-net");
    runtime.core.node.instance_id = Some(*instance_id.as_bytes());
    runtime.core.node.hostname = Some("portable-node".to_owned());
    runtime.core.routes.ipv4 = Some("10.20.0.91/16".parse().unwrap());
    runtime.core.routes.proxy_networks = vec![ProxyNetworkConfig {
        real: "10.40.0.0/16".parse().unwrap(),
        mapped: Some("10.50.0.0/16".parse().unwrap()),
    }];
    runtime.stun_info.public_ip = vec!["192.0.2.91".to_owned()];
    let core = build_portable_for_test(runtime).unwrap();
    let listener = Url::parse("tcp://0.0.0.0:11010").unwrap();

    let snapshot = core.node_snapshot(vec![listener.clone()]).await;

    assert_eq!(snapshot.peer_id, core.my_peer_id());
    assert_eq!(snapshot.instance_id, instance_id);
    assert_eq!(snapshot.hostname, "portable-node");
    assert_eq!(snapshot.ipv4_addr, Some("10.20.0.91/16".parse().unwrap()));
    assert_eq!(snapshot.proxy_networks.len(), 1);
    assert_eq!(snapshot.listeners, vec![listener]);
    assert_eq!(snapshot.stun_info.public_ip, vec!["192.0.2.91"]);
    assert_eq!(snapshot.version, env!("CARGO_PKG_VERSION"));
    assert!(snapshot.public_ipv6_addr.is_none());
    assert!(snapshot.ipv6_public_addr_prefix.is_none());

    let dns_identity = core.dns_route_identity();
    assert_eq!(
        dns_identity,
        (
            "portable-node".to_owned(),
            Some("10.20.0.91/16".parse::<cidr::Ipv4Inet>().unwrap().into()),
        )
    );
}

#[tokio::test]
async fn portable_peer_manager_auth_uses_managed_credentials() {
    let admin_a = build_portable_for_test(portable_runtime_config("portable-net")).unwrap();
    let admin_b = build_portable_for_test(portable_runtime_config("portable-net")).unwrap();
    let generated = admin_a.credential_manager().generate_credential(
        vec!["guest".to_owned()],
        false,
        Vec::new(),
        Duration::from_secs(3600),
    );
    let private_bytes: [u8; 32] = BASE64_STANDARD
        .decode(generated.secret)
        .unwrap()
        .try_into()
        .unwrap();
    let public_key = PublicKey::from(&StaticSecret::from(private_bytes));

    assert!(
        admin_a
            .context
            .trust
            .is_pubkey_trusted(public_key.as_bytes(), "portable-net")
    );
    assert!(
        !admin_a
            .context
            .trust
            .is_pubkey_trusted(public_key.as_bytes(), "other")
    );
    let trusted = admin_a.context.trust.trusted_credential_pubkeys("secret");
    assert_eq!(trusted.len(), 1);

    let propagated_key = trusted[0].credential.as_ref().unwrap().pubkey.clone();
    admin_b.context.trust.update_trusted_keys(
        std::collections::HashMap::from([(
            propagated_key.clone(),
            crate::peers::context::TrustedKeyMetadata {
                source: crate::peers::context::TrustedKeySource::OspfCredential,
                expiry_unix: None,
            },
        )]),
        "portable-net",
    );
    assert!(
        admin_b
            .context
            .trust
            .is_pubkey_trusted(&propagated_key, "portable-net")
    );
    assert!(admin_b.context.trust.is_pubkey_trusted_with_source(
        &propagated_key,
        "portable-net",
        crate::peers::context::TrustedKeySource::OspfCredential,
    ));
    assert!(!admin_b.context.trust.is_pubkey_trusted_with_source(
        &propagated_key,
        "portable-net",
        crate::peers::context::TrustedKeySource::OspfNode,
    ));

    assert!(
        admin_a
            .credential_manager()
            .revoke_credential(&generated.credential_id)
            .unwrap()
    );
    admin_b
        .context
        .trust
        .update_trusted_keys(std::collections::HashMap::new(), "portable-net");
    assert!(
        !admin_b
            .context
            .trust
            .is_pubkey_trusted(&propagated_key, "portable-net")
    );
}

#[tokio::test]
async fn ipv4_broadcast_uses_local_subnet() {
    for (prefix, dst, expected) in [
        (Some(24), "10.126.126.255", true),
        (Some(24), "203.0.113.255", false),
        (Some(16), "203.0.255.255", false),
        (Some(31), "10.126.126.11", false),
        (Some(32), "10.126.126.10", false),
        (None, "10.126.126.255", false),
        (None, "255.255.255.255", true),
        (None, "224.0.0.1", true),
    ] {
        let mut runtime = portable_runtime_config("portable-net");
        runtime.core.routes.ipv4 =
            prefix.map(|len| cidr::Ipv4Inet::new("10.126.126.10".parse().unwrap(), len).unwrap());
        let core = build_portable_for_test(runtime).unwrap();
        assert_eq!(
            core.packet_io
                .is_all_peers_broadcast_ipv4(&dst.parse().unwrap()),
            expected,
            "prefix {prefix:?}, destination {dst}",
        );
    }
}

#[tokio::test]
async fn portable_host_policy_controls_local_exit_node_fallback() {
    let external_ipv4 = Ipv4Addr::new(203, 0, 113, 10);
    let default_core = build_portable_for_test(portable_runtime_config("portable-net")).unwrap();
    assert_eq!(
        default_core.get_msg_dst_peer_ipv4(&external_ipv4).await,
        (Vec::new(), false)
    );

    let mut runtime = portable_runtime_config("portable-net");
    runtime.host_routing.local_exit_node_fallback = true;
    let fallback_core = build_portable_for_test(runtime).unwrap();
    assert_eq!(
        fallback_core.get_msg_dst_peer_ipv4(&external_ipv4).await,
        (vec![fallback_core.my_peer_id()], true)
    );
}

#[tokio::test]
async fn portable_peer_manager_rejects_inconsistent_network_names() {
    let mut runtime = portable_runtime_config("identity-net");
    runtime.core.node.network_name = "node-net".to_owned();
    let (packet_tx, _packet_rx) = host_packet_channel();

    let result =
        PeerManagerCore::new_portable_for_test(PeerNetworkConfig::for_test(runtime), packet_tx);

    assert!(result.is_err());
}

#[tokio::test]
async fn portable_peer_manager_rejects_unavailable_config_capabilities() {
    let mut digest_mismatch = portable_runtime_config("portable-net");
    digest_mismatch.network_identity.network_secret_digest = Some([1; 32]);
    assert!(build_portable_for_test(digest_mismatch).is_err());

    let mut secure_without_keys = portable_runtime_config("portable-net");
    secure_without_keys.secure_mode = Some(crate::proto::common::SecureModeConfig {
        enabled: true,
        ..Default::default()
    });
    assert!(build_portable_for_test(secure_without_keys).is_err());

    let mut mismatched_keys = portable_runtime_config("portable-net");
    mismatched_keys.secure_mode = Some(credential_secure_mode());
    mismatched_keys
        .secure_mode
        .as_mut()
        .unwrap()
        .local_public_key = Some(BASE64_STANDARD.encode([9; 32]));
    assert!(build_portable_for_test(mismatched_keys).is_err());

    let mut credential_without_secure_mode = portable_runtime_config("portable-net");
    credential_without_secure_mode
        .network_identity
        .network_secret = None;
    credential_without_secure_mode
        .network_identity
        .network_secret_digest = None;
    assert!(build_portable_for_test(credential_without_secure_mode).is_err());
}

#[tokio::test]
async fn portable_peer_manager_accepts_credential_client_config() {
    let mut runtime = portable_runtime_config("portable-net");
    runtime.network_identity.network_secret = None;
    runtime.network_identity.network_secret_digest = None;
    runtime.secure_mode = Some(credential_secure_mode());

    let core = build_portable_for_test(runtime).unwrap();
    assert!(core.context.settings.feature_flags().is_credential_peer);
    assert!(
        core.context
            .settings
            .network_identity()
            .network_secret
            .is_none()
    );
    assert!(core.encoding.is_secure_mode_enabled);
    core.clear_resources().await;
}

#[tokio::test]
async fn portable_peer_manager_accepts_legacy_unlimited_limits() {
    let runtime = portable_runtime_config("portable-net");
    let mut flags = PeerNetworkConfig::for_test(runtime.clone()).snapshot.flags;
    flags.instance_recv_bps_limit = u64::MAX;
    flags.foreign_relay_bps_limit = u64::MAX;
    let mut config = PeerNetworkConfig::for_test(runtime.clone());
    config.snapshot = PeerRuntimeSnapshot::new(runtime, flags);

    let core = build_portable_config_for_test(config).unwrap();
    assert!(
        core.context
            .limits
            .recv_limiter("portable-net", false)
            .is_none()
    );
    assert!(
        core.context
            .limits
            .recv_limiter("foreign-net", true)
            .is_none()
    );
    core.clear_resources().await;
}

#[tokio::test]
async fn portable_peer_manager_builds_configured_recv_limiters() {
    let mut runtime = portable_runtime_config("portable-net");
    runtime.core.traffic.instance_recv_bps_limit = Some(1024);
    runtime.core.traffic.foreign_relay_bps_limit = Some(2048);
    let core = build_portable_for_test(runtime).unwrap();

    let instance_a = core
        .context
        .limits
        .recv_limiter("portable-net", false)
        .unwrap();
    let instance_b = core
        .context
        .limits
        .recv_limiter("other-net", false)
        .unwrap();
    assert!(Arc::ptr_eq(&instance_a, &instance_b));

    let foreign_a = core.context.limits.recv_limiter("foreign-a", true).unwrap();
    let foreign_a_again = core.context.limits.recv_limiter("foreign-a", true).unwrap();
    let foreign_b = core.context.limits.recv_limiter("foreign-b", true).unwrap();
    let foreign_named_instance = core.context.limits.recv_limiter("instance", true).unwrap();
    assert!(Arc::ptr_eq(&foreign_a, &foreign_a_again));
    assert!(!Arc::ptr_eq(&foreign_a, &foreign_b));
    assert!(!Arc::ptr_eq(&instance_a, &foreign_a));
    assert!(!Arc::ptr_eq(&instance_a, &foreign_named_instance));

    core.clear_resources().await;
    assert!(
        core.context
            .limits
            .recv_limiter("portable-net", false)
            .is_none()
    );
    assert!(
        core.context
            .limits
            .recv_limiter("foreign-a", true)
            .is_none()
    );
}

#[tokio::test]
async fn portable_peer_manager_rejects_invalid_identity_and_prefixes() {
    let mut digest_only = portable_runtime_config("portable-net");
    digest_only.network_identity.network_secret = None;
    digest_only.network_identity.network_secret_digest = Some([1; 32]);
    assert!(build_portable_for_test(digest_only).is_err());

    let mut proxy_host_bits = portable_runtime_config("portable-net");
    proxy_host_bits.core.routes.proxy_networks = vec![crate::config::ProxyNetworkConfig {
        real: "10.50.0.7/16".parse().unwrap(),
        mapped: None,
    }];
    assert!(build_portable_for_test(proxy_host_bits).is_err());

    let mut wrong_proxy_family = portable_runtime_config("portable-net");
    wrong_proxy_family.core.routes.proxy_networks = vec![crate::config::ProxyNetworkConfig {
        real: "10.50.0.0/16".parse().unwrap(),
        mapped: Some("2001:db8::/64".parse().unwrap()),
    }];
    assert!(build_portable_for_test(wrong_proxy_family).is_err());

    let mut advertised = portable_runtime_config("portable-net");
    advertised
        .core
        .routes
        .advertised_routes
        .push("10.60.0.0/16".parse().unwrap());
    assert!(build_portable_for_test(advertised).is_err());

    let mut foreign = portable_runtime_config("portable-net");
    foreign
        .core
        .routes
        .foreign_networks
        .push(crate::config::ForeignNetworkConfig {
            name: "other-net".to_owned(),
            cidrs: Vec::new(),
        });
    assert!(build_portable_for_test(foreign).is_err());
}

#[test]
fn portable_peer_manager_reports_missing_tokio_runtime() {
    let result = build_portable_for_test(portable_runtime_config("portable-net"));

    let Err(error) = result else {
        panic!("construction outside Tokio must fail");
    };
    assert!(error.to_string().contains("entered Tokio runtime"));
}

#[test]
fn recent_traffic_fanout_policy_only_marks_single_peer() {
    assert!(should_mark_recent_traffic_for_fanout(0));
    assert!(should_mark_recent_traffic_for_fanout(1));
    assert!(!should_mark_recent_traffic_for_fanout(2));
}

fn resolved_remote_addr_from_url(addr: Option<&str>) -> Option<ProtoUrl> {
    addr.map(|addr| Url::parse(addr).unwrap().into())
}

#[test]
fn resolved_remote_addr_check_rejects_virtual_network_ip() {
    let context: Arc<CorePeerContext> = {
        let mut config = crate::peers::test_support::TestPeerConfig::default();
        config.0.runtime.core.routes.ipv4 = Some("10.144.0.0/16".parse().unwrap());
        Arc::new(config.build())
    };
    let resolved_remote_addr = resolved_remote_addr_from_url(Some("tcp://10.144.0.2:1234"));

    let err = check_resolved_remote_addr_not_from_virtual_network(
        &context.settings,
        resolved_remote_addr,
    );

    assert!(matches!(err, Err(Error::Other(_))));
}

#[test]
fn resolved_remote_addr_check_allows_external_or_non_ip_sources() {
    let context: Arc<CorePeerContext> = {
        let mut config = crate::peers::test_support::TestPeerConfig::default();
        config.0.runtime.core.routes.ipv4 = Some("10.144.0.0/16".parse().unwrap());
        Arc::new(config.build())
    };
    for resolved_remote_addr_url in [
        Some("tcp://192.0.2.10:1234"),
        Some("tcp://example.test:1234"),
        Some("ring://peer"),
        Some("unix:///tmp/easytier.sock"),
        None,
    ] {
        assert!(
            check_resolved_remote_addr_not_from_virtual_network(
                &context.settings,
                resolved_remote_addr_from_url(resolved_remote_addr_url),
            )
            .is_ok()
        );
    }
}

#[test]
fn resolved_remote_addr_check_allows_loopback_inside_virtual_network() {
    let context: Arc<CorePeerContext> = {
        let mut config = crate::peers::test_support::TestPeerConfig::default();
        config.0.runtime.core.routes.ipv4 = Some("0.0.0.0/0".parse().unwrap());
        Arc::new(config.build())
    };
    let resolved_remote_addr = resolved_remote_addr_from_url(Some("tcp://127.0.0.1:1234"));

    let ret = check_resolved_remote_addr_not_from_virtual_network(
        &context.settings,
        resolved_remote_addr,
    );

    assert!(ret.is_ok());
}

#[test]
fn disable_relay_data_classifies_data_plane_packets_only() {
    for packet_type in [
        PacketType::Data,
        PacketType::KcpSrc,
        PacketType::KcpDst,
        PacketType::QuicSrc,
        PacketType::QuicDst,
        PacketType::DataWithKcpSrcModified,
        PacketType::DataWithQuicSrcModified,
        PacketType::ForeignNetworkPacket,
    ] {
        assert!(is_relay_data_packet_type(packet_type as u8));
    }

    for packet_type in [
        PacketType::RpcReq,
        PacketType::RpcResp,
        PacketType::Ping,
        PacketType::Pong,
        PacketType::HandShake,
        PacketType::NoiseHandshakeMsg1,
        PacketType::NoiseHandshakeMsg2,
        PacketType::NoiseHandshakeMsg3,
        PacketType::RelayHandshake,
        PacketType::RelayHandshakeAck,
    ] {
        assert!(!is_relay_data_packet_type(packet_type as u8));
    }
}

#[test]
fn disable_relay_data_inspects_foreign_network_inner_packet_type() {
    let network_name = "net1".to_string();

    let mut rpc_packet = ZCPacket::new_with_payload(b"rpc");
    rpc_packet.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
    let mut foreign_rpc_packet = ZCPacket::new_for_foreign_network(&network_name, 2, &rpc_packet);
    foreign_rpc_packet.fill_peer_manager_hdr(10, 20, PacketType::ForeignNetworkPacket as u8);

    assert_eq!(
        foreign_rpc_packet.foreign_network_inner_packet_type(),
        Some(PacketType::RpcReq as u8)
    );
    assert!(!is_relay_data_zc_packet(&foreign_rpc_packet));

    let mut data_packet = ZCPacket::new_with_payload(b"data");
    data_packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
    let mut foreign_data_packet = ZCPacket::new_for_foreign_network(&network_name, 2, &data_packet);
    foreign_data_packet.fill_peer_manager_hdr(10, 20, PacketType::ForeignNetworkPacket as u8);

    assert_eq!(
        foreign_data_packet.foreign_network_inner_packet_type(),
        Some(PacketType::Data as u8)
    );
    assert!(is_relay_data_zc_packet(&foreign_data_packet));
}

fn data_packet(from_peer_id: PeerId, to_peer_id: PeerId) -> ZCPacket {
    let mut packet = ZCPacket::new_with_payload(b"data");
    packet.fill_peer_manager_hdr(from_peer_id, to_peer_id, PacketType::Data as u8);
    packet
}

#[test]
fn forged_attached_source_header_does_not_bypass_relay_disable() {
    let packet = data_packet(77, 3);
    for origin in [
        PeerConnectionOrigin::Manual,
        PeerConnectionOrigin::Direct,
        PeerConnectionOrigin::Listener,
        PeerConnectionOrigin::TcpHolePunch,
        PeerConnectionOrigin::UdpHolePunch,
    ] {
        let network_ingress = PeerPacketIngress::Peer {
            peer_id: 2,
            conn_id: PeerConnId::new_v4(),
            origin,
        };

        assert!(should_drop_relay_data(
            true,
            &packet,
            network_ingress,
            || false,
        ));
    }
}

#[test]
fn attached_ingress_and_destination_bypass_relay_disable() {
    let packet = data_packet(2, 3);
    let attached_ingress = PeerPacketIngress::Peer {
        peer_id: 2,
        conn_id: PeerConnId::new_v4(),
        origin: PeerConnectionOrigin::Attached,
    };
    let network_ingress = PeerPacketIngress::Peer {
        peer_id: 2,
        conn_id: PeerConnId::new_v4(),
        origin: PeerConnectionOrigin::Listener,
    };

    assert!(!should_drop_relay_data(
        true,
        &packet,
        attached_ingress,
        || false,
    ));
    assert!(!should_drop_relay_data(
        true,
        &packet,
        network_ingress,
        || true,
    ));
}

fn route_with_ipv4(
    peer_id: u32,
    ipv4_addr: Option<std::net::Ipv4Addr>,
) -> crate::proto::core_peer::peer::Route {
    crate::proto::core_peer::peer::Route {
        peer_id,
        ipv4_addr: ipv4_addr.map(|addr| cidr::Ipv4Inet::new(addr, 24).unwrap().into()),
        ..Default::default()
    }
}

#[test]
fn ipv4_broadcast_peer_selection_skips_peers_without_ipv4() {
    let routes = vec![
        route_with_ipv4(1, Some(std::net::Ipv4Addr::new(10, 126, 126, 1))),
        route_with_ipv4(2, None),
        route_with_ipv4(3, Some(std::net::Ipv4Addr::new(10, 126, 126, 3))),
        route_with_ipv4(4, None),
    ];

    assert_eq!(
        PeerPacketIo::select_ipv4_broadcast_peers(&routes, 3),
        vec![1]
    );
}

#[tokio::test]
#[ignore = "release performance baseline"]
async fn bench_inbound_pipeline() {
    use super::pipeline::PeerPipelineEntry;

    struct Pass;
    #[async_trait::async_trait]
    impl PeerPacketFilter for Pass {}

    let mut packet = ZCPacket::new_with_payload(&[0; 64]);
    packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
    for count in [0, 2, 6] {
        let pipeline = Arc::new(ArcSwap::from_pointee(
            (0..count)
                .map(|_| PeerPipelineEntry::permanent(Arc::new(Pass)))
                .collect::<Vec<_>>(),
        ));
        let mut worker = WorkerPipeline::new(&pipeline);
        for sample in 0..10 {
            let start = std::time::Instant::now();
            for _ in 0..20_000 {
                worker.deliver(std::hint::black_box(packet.clone())).await;
            }
            if sample > 0 {
                println!("inbound_{count}_ns {}", start.elapsed().as_nanos() / 20_000);
            }
        }
    }
}

#[tokio::test]
#[ignore = "release performance baseline"]
async fn bench_nic_outbound() {
    let mut runtime = portable_runtime_config("nic-benchmark");
    runtime.host_routing.local_exit_node_fallback = true;
    let mut config = PeerNetworkConfig::for_test(runtime);
    config.snapshot.flags.enable_encryption = false;
    let sender = build_portable_config_for_test(config).unwrap();
    // 在本节点转发队列处读取，计入成功出站的工作，避免计入对端入站处理。
    let mut queue = sender.packet_recv.lock().take().unwrap();
    let dst: IpAddr = "192.0.2.1".parse().unwrap();
    let mut bytes = [0u8; 64];
    bytes[0] = 0x45;
    bytes[2..4].copy_from_slice(&64u16.to_be_bytes());
    bytes[8] = 64;
    bytes[9] = 253;
    set_packet_destination(&mut bytes, dst);
    let packet = ZCPacket::new_with_payload(&bytes);
    for sample in 0..10 {
        let start = std::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(10), async {
            for _ in 0..2000 {
                sender
                    .send_msg_by_ip(packet.clone(), dst, false)
                    .await
                    .unwrap();
                let received = crate::peers::recv_packet_from_chan(&mut queue)
                    .await
                    .unwrap();
                assert_eq!(received.payload(), &bytes);
            }
        })
        .await
        .unwrap();
        if sample > 0 {
            println!("nic_outbound_ns {}", start.elapsed().as_nanos() / 2000);
        }
    }
}

#[tokio::test]
async fn builtin_delivery_keeps_its_registration_priority() {
    struct Capture(tokio::sync::mpsc::UnboundedSender<u8>);

    #[async_trait::async_trait]
    impl PeerPacketFilter for Capture {
        async fn try_process_packet_from_peer(&self, packet: ZCPacket) -> PeerPacketFilterResult {
            self.0.send(packet.payload()[0]).unwrap();
            PeerPacketFilterResult::Consumed
        }
    }

    let config = PeerNetworkConfig::for_test(portable_runtime_config("builtin-priority"));
    let (nic, mut nic_rx) = host_packet_channel();
    let core = PeerManagerCore::new_portable_for_test(config, nic.clone()).unwrap();
    let pipeline = &core.packet_io.peer_packet_process_pipeline;
    let (first, mut first_rx) = mpsc::unbounded_channel();
    let _first = core
        .packet_io
        .register_peer_filter(Arc::new(Capture(first)));
    let (rpc, mut rpc_rx) = mpsc::unbounded_channel();
    init_packet_process_pipeline(pipeline, nic, rpc).await;
    let (last, mut last_rx) = mpsc::unbounded_channel();
    let last = core.packet_io.register_peer_filter(Arc::new(Capture(last)));
    let mut worker = WorkerPipeline::new(pipeline);
    let make = |kind, seq| {
        let mut packet = ZCPacket::new_with_payload(&[seq]);
        packet.fill_peer_manager_hdr(1, 2, kind as u8);
        packet
    };

    worker.deliver(make(PacketType::Data, 1)).await;
    assert_eq!(last_rx.try_recv().unwrap(), 1);
    last.close();
    worker.deliver(make(PacketType::Data, 2)).await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), nic_rx.recv())
            .await
            .unwrap()
            .unwrap()
            .payload(),
        &[2]
    );
    worker.deliver(make(PacketType::RpcReq, 3)).await;
    assert_eq!(rpc_rx.try_recv().unwrap().payload(), &[3]);
    worker.deliver(make(PacketType::HandShake, 4)).await;
    assert_eq!(first_rx.try_recv().unwrap(), 4);
}
