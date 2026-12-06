use super::*;
use crate::{
    config::{
        NetworkIdentity,
        peers::{PeerGroupIdentity, PeerRuntimeSnapshot},
        runtime::CoreRuntimeConfig,
    },
    peers::{context::CorePeerContextAdapters, peer_manager::PeerManagerCore},
};
use crate::{gateway::vpn_portal::validate_client_name, socket::SocketListener};
use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use cidr::Ipv4Inet;
use std::{
    future::pending,
    net::IpAddr,
    sync::{
        Mutex as StdMutex, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};
use tokio::sync::{Notify, mpsc};
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Default)]
struct RecordingEvents(std::sync::Mutex<Vec<CoreEvent>>);

impl CoreEventSink for RecordingEvents {
    fn emit(&self, event: CoreEvent) {
        self.0.lock().unwrap().push(event);
    }
}

struct StaticPortalHost {
    listeners: StdMutex<Option<Vec<PortalListener>>>,
}

impl StaticPortalHost {
    fn new(listeners: Vec<PortalListener>) -> Arc<Self> {
        Arc::new(Self {
            listeners: StdMutex::new(Some(listeners)),
        })
    }
}

#[async_trait]
impl PortalHost for StaticPortalHost {
    async fn start_listeners(&self) -> anyhow::Result<Vec<PortalListener>> {
        self.listeners
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| anyhow::anyhow!("test listeners already started"))
    }

    fn name(&self) -> String {
        "test".to_owned()
    }

    fn render_client_config(&self, plan: &PortalClientConfigPlan) -> String {
        format!(
            "config:{}:{}:{}",
            plan.name,
            plan.address,
            plan.allowed_ips.join(",")
        )
    }
}

#[derive(Debug)]
struct PendingPortalListener {
    url: url::Url,
    accept_calls: Arc<AtomicUsize>,
}

#[async_trait]
impl SocketListener for PendingPortalListener {
    type Accepted = PortalSession;

    async fn listen(&mut self) -> anyhow::Result<()> {
        Ok(())
    }

    async fn accept(&mut self) -> anyhow::Result<Self::Accepted> {
        self.accept_calls.fetch_add(1, Ordering::SeqCst);
        pending().await
    }

    fn local_url(&self) -> url::Url {
        self.url.clone()
    }
}

#[derive(Debug)]
struct FailingListenPortalListener {
    url: url::Url,
    listening: Arc<Notify>,
    fail: Arc<Notify>,
}

#[async_trait]
impl SocketListener for FailingListenPortalListener {
    type Accepted = PortalSession;

    async fn listen(&mut self) -> anyhow::Result<()> {
        self.listening.notify_one();
        self.fail.notified().await;
        anyhow::bail!("listener setup failed")
    }

    async fn accept(&mut self) -> anyhow::Result<Self::Accepted> {
        unreachable!("failed listeners cannot accept")
    }

    fn local_url(&self) -> url::Url {
        self.url.clone()
    }
}

#[derive(Debug)]
struct FailingAcceptPortalListener {
    url: url::Url,
}

#[async_trait]
impl SocketListener for FailingAcceptPortalListener {
    type Accepted = PortalSession;

    async fn listen(&mut self) -> anyhow::Result<()> {
        Ok(())
    }

    async fn accept(&mut self) -> anyhow::Result<Self::Accepted> {
        anyhow::bail!("listener receive failed")
    }

    fn local_url(&self) -> url::Url {
        self.url.clone()
    }
}

struct RestartingPortalHost {
    starts: AtomicUsize,
    accept_calls: Arc<AtomicUsize>,
}

#[async_trait]
impl PortalHost for RestartingPortalHost {
    async fn start_listeners(&self) -> anyhow::Result<Vec<PortalListener>> {
        let attempt = self.starts.fetch_add(1, Ordering::SeqCst);
        let url = format!("test://127.0.0.1:{}", 10000 + attempt)
            .parse()
            .unwrap();
        if attempt == 0 {
            Ok(vec![Box::new(FailingAcceptPortalListener { url })])
        } else {
            Ok(vec![Box::new(PendingPortalListener {
                url,
                accept_calls: self.accept_calls.clone(),
            })])
        }
    }

    fn name(&self) -> String {
        "test".to_owned()
    }

    fn render_client_config(&self, plan: &PortalClientConfigPlan) -> String {
        format!("config:{}", plan.name)
    }
}

#[derive(Default)]
struct RuntimeObservingEvents {
    module: StdMutex<Weak<PortalModule<PeerManagerCore>>>,
    runtime_visible_on_start: AtomicBool,
}

impl CoreEventSink for RuntimeObservingEvents {
    fn emit(&self, event: CoreEvent) {
        if matches!(event, CoreEvent::VpnPortalStarted(_))
            && let Some(module) = self.module.lock().unwrap().upgrade()
            && let Ok(runtime) = module.runtime.try_lock()
        {
            self.runtime_visible_on_start.store(
                runtime
                    .as_ref()
                    .is_some_and(|runtime| !runtime.cancel.is_cancelled()),
                Ordering::SeqCst,
            );
        }
    }
}

struct TaskDropCounter(Arc<AtomicUsize>);

impl Drop for TaskDropCounter {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn runtime_config() -> CoreRuntimeConfigStore {
    let mut peer = PeerRuntimeSnapshot::default();
    peer.runtime.network_identity =
        NetworkIdentity::new("portal-test".to_owned(), "shared-secret".to_owned());
    peer.runtime.core.routes.ipv4 = Some("10.82.0.1/24".parse().unwrap());
    peer.acl_group_declarations = vec![PeerGroupIdentity {
        group_name: "ops".to_owned(),
        group_secret: "ops-secret".to_owned(),
    }];
    CoreRuntimeConfigStore::new(CoreRuntimeConfig::default(), Arc::new(peer))
}

fn client(name: &str, virtual_ip: Ipv4Addr, groups: &[&str]) -> PortalClientConfig {
    PortalClientConfig {
        name: name.to_owned(),
        virtual_ip: Ipv4Inet::new(virtual_ip, 24).unwrap(),
        groups: groups.iter().map(|group| (*group).to_owned()).collect(),
    }
}

fn traffic_metrics(
    peer_manager: &PeerManagerCore,
    clients: &[&str],
) -> Arc<StdRwLock<BTreeMap<String, PortalClientTrafficMetrics>>> {
    let stats = peer_manager.stats_manager();
    Arc::new(StdRwLock::new(
        clients
            .iter()
            .map(|name| {
                (
                    (*name).to_owned(),
                    PortalClientTrafficMetrics::new(&stats, "portal-test", name),
                )
            })
            .collect(),
    ))
}

fn raw_ipv4(source: Ipv4Addr, destination: Ipv4Addr) -> Vec<u8> {
    let mut packet = vec![0u8; 28];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&28u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 1;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    packet[20] = 8;
    packet
}

#[test]
fn portal_client_packet_requires_its_assigned_source() {
    let assigned = Ipv4Addr::new(10, 82, 0, 2);

    assert!(has_ipv4_source(
        &raw_ipv4(assigned, Ipv4Addr::new(10, 82, 0, 1)),
        assigned
    ));
    assert!(!has_ipv4_source(
        &raw_ipv4(Ipv4Addr::new(10, 82, 0, 99), Ipv4Addr::new(10, 82, 0, 1)),
        assigned
    ));
    assert!(!has_ipv4_source(&[0u8; 8], assigned));
}

#[tokio::test]
async fn portal_client_traffic_accumulates_across_sessions() {
    let stats = StatsManager::new();
    let first = PortalClientTrafficMetrics::new(&stats, "portal-test", "client-a");
    first.record_upload(80);
    first.record_download(120);
    drop(first);

    let reconnected = PortalClientTrafficMetrics::new(&stats, "portal-test", "client-a");
    reconnected.record_upload(20);
    reconnected.record_download(30);

    let labels = LabelSet::new()
        .with_label_type(LabelType::NetworkName("portal-test".to_owned()))
        .with_label_type(LabelType::VpnPortalClient("client-a".to_owned()));
    assert_eq!(
        stats
            .get_metric(MetricName::VpnPortalClientBytesTx, &labels)
            .unwrap()
            .value,
        100
    );
    assert_eq!(
        stats
            .get_metric(MetricName::VpnPortalClientPacketsTx, &labels)
            .unwrap()
            .value,
        2
    );
    assert_eq!(
        stats
            .get_metric(MetricName::VpnPortalClientBytesRx, &labels)
            .unwrap()
            .value,
        150
    );
    assert_eq!(
        stats
            .get_metric(MetricName::VpnPortalClientPacketsRx, &labels)
            .unwrap()
            .value,
        2
    );
    assert!(stats.export_prometheus().contains(
        "vpn_portal_client_bytes_tx{network_name=\"portal-test\",vpn_portal_client=\"client-a\"} 100"
    ));
    stats.stop_cleanup_task().await;
}

fn network_runtime() -> (Arc<PeerManagerCore>, CoreRuntimeConfigStore) {
    network_runtime_with_secure_mode(false)
}

fn secure_network_runtime() -> (Arc<PeerManagerCore>, CoreRuntimeConfigStore) {
    network_runtime_with_secure_mode(true)
}

fn network_runtime_with_secure_mode(
    secure_mode: bool,
) -> (Arc<PeerManagerCore>, CoreRuntimeConfigStore) {
    let store = runtime_config();
    if secure_mode {
        let private = StaticSecret::from([42; 32]);
        let public = PublicKey::from(&private);
        store.update_peer_with(|peer| {
            peer.runtime.secure_mode = Some(crate::proto::common::SecureModeConfig {
                enabled: true,
                local_private_key: Some(BASE64_STANDARD.encode(private.to_bytes())),
                local_public_key: Some(BASE64_STANDARD.encode(public.as_bytes())),
            });
        });
    }
    let snapshot = store.snapshot();
    let runtime = snapshot.peer.runtime.clone();
    let mut portable = crate::config::peers::PeerNetworkConfig::for_test(runtime);
    portable.snapshot.acl_group_declarations = snapshot.peer.acl_group_declarations.clone();
    let (packet_sender, _packet_receiver) = crate::host::packet::host_packet_channel();
    let public_ipv6_runtime = crate::peers::public_ipv6::CorePublicIpv6Runtime::new(
        store.clone(),
        Arc::new(()),
        Arc::new(()),
    );
    let peer = Arc::new(
        PeerManagerCore::new(
            portable,
            Vec::new(),
            store.clone(),
            CorePeerContextAdapters {
                stun_info_source: Some(Arc::new(())),
                events: Arc::new(()),
                credential_storage: None,
                aead_factory: None,
            },
            packet_sender,
            public_ipv6_runtime,
            Arc::new(()),
        )
        .unwrap(),
    );
    (peer, store)
}

#[test]
fn portal_runtime_rejects_duplicate_names_and_virtual_ips() {
    let runtime_config = runtime_config();
    let snapshot = runtime_config.snapshot();
    let alice = client("alice", Ipv4Addr::new(10, 82, 0, 2), &["ops"]);

    let duplicate_name = PortalRuntimeConfig {
        clients: vec![
            alice.clone(),
            client("alice", Ipv4Addr::new(10, 82, 0, 3), &["ops"]),
        ],
    };
    let error = validate_clients(&duplicate_name, snapshot.as_ref())
        .unwrap_err()
        .to_string();
    assert!(error.contains("duplicate VPN portal client name"));

    let duplicate_ip = PortalRuntimeConfig {
        clients: vec![alice, client("bob", Ipv4Addr::new(10, 82, 0, 2), &["ops"])],
    };
    let error = validate_clients(&duplicate_ip, snapshot.as_ref())
        .unwrap_err()
        .to_string();
    assert!(error.contains("duplicate VPN portal virtual IP"));
}

#[test]
fn portal_runtime_rejects_unknown_acl_groups() {
    let runtime_config = runtime_config();
    let config = PortalRuntimeConfig {
        clients: vec![client("alice", Ipv4Addr::new(10, 82, 0, 2), &["unknown"])],
    };
    let error = validate_clients(&config, runtime_config.snapshot().as_ref())
        .unwrap_err()
        .to_string();
    assert!(error.contains("unknown ACL group"));
}

#[test]
fn portal_runtime_rejects_credential_node() {
    let runtime_config = runtime_config();
    runtime_config.update_peer_with(|peer| {
        peer.runtime.network_identity.network_secret = None;
    });
    let config = PortalRuntimeConfig {
        clients: vec![client("alice", Ipv4Addr::new(10, 82, 0, 2), &["ops"])],
    };

    let error = validate_clients(&config, runtime_config.snapshot().as_ref())
        .unwrap_err()
        .to_string();

    assert!(error.contains("VPN portal requires an admin node"));
}

#[test]
fn portal_client_cidr_is_independent_of_host_addressing() {
    let runtime_config = runtime_config();
    runtime_config.update_peer_with(|peer| peer.runtime.core.routes.ipv4 = None);
    runtime_config.update_services(|services| services.dhcp_ipv4 = true);
    let config = PortalRuntimeConfig {
        clients: vec![PortalClientConfig {
            name: "alice".to_owned(),
            virtual_ip: "10.82.0.2/16".parse().unwrap(),
            groups: vec!["ops".to_owned()],
        }],
    };

    validate_clients(&config, runtime_config.snapshot().as_ref()).unwrap();
}

#[test]
fn portal_session_debug_redacts_identity_private_key() {
    let identity_private_key = [173u8; 32];
    let (_to_runtime, from_client) = mpsc::channel(1);
    let (to_client, _from_runtime) = mpsc::channel(1);
    let (_endpoint_sender, endpoint) = tokio::sync::watch::channel("portal://alice".to_owned());
    let session = PortalSession {
        client_name: "alice".to_owned(),
        endpoint,
        identity_private_key,
        from_client,
        to_client,
    };

    let rendered = format!("{session:?}");
    assert!(!rendered.contains("identity_private_key"));
    assert!(!rendered.contains(&format!("{identity_private_key:?}")));
}

#[tokio::test]
async fn portal_session_publishes_virtual_ip_before_first_client_packet() {
    let (peer_manager, _) = network_runtime();
    peer_manager.run().await.unwrap();
    let virtual_ip = Ipv4Addr::new(10, 82, 0, 2);
    let config = PortalRuntimeConfig {
        clients: vec![client("alice", virtual_ip, &["ops"])],
    };
    let statuses = Arc::new(RwLock::new(BTreeMap::from([(
        "alice".to_owned(),
        ClientStatus::default(),
    )])));
    let session_locks = Arc::new(RwLock::new(BTreeMap::from([(
        "alice".to_owned(),
        Arc::new(Mutex::new(())),
    )])));
    let (to_runtime, from_client) = mpsc::channel(1);
    let (to_client, mut from_runtime) = mpsc::channel(1);
    let (endpoint_sender, endpoint) = tokio::sync::watch::channel("portal://alice".to_owned());
    let session = PortalSession {
        client_name: "alice".to_owned(),
        endpoint,
        identity_private_key: [173u8; 32],
        from_client,
        to_client,
    };
    let cancel = CancellationToken::new();
    let task = tokio::spawn(PortalModule::run_session(
        session,
        "portal://listener".parse().unwrap(),
        Arc::new(PortalSessions {
            network: peer_manager.clone(),
            config: Arc::new(StdRwLock::new(config)),
            statuses: statuses.clone(),
            session_locks,
            traffic_metrics: traffic_metrics(&peer_manager, &["alice"]),
            events: Arc::new(()),
            cancel,
        }),
    ));

    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let status = statuses.read().await.get("alice").cloned().unwrap();
            if status.state == PortalClientState::Online && status.tunnel_ip == Some(virtual_ip) {
                return;
            }
            assert_ne!(
                status.state,
                PortalClientState::Error,
                "portal session failed before publishing virtual IP: {:?}",
                status.error
            );
            assert!(
                !task.is_finished(),
                "portal session ended before publishing virtual IP"
            );
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("configured virtual IP was not published before the first client packet");

    let mesh_packet = raw_ipv4(Ipv4Addr::new(10, 82, 0, 1), virtual_ip);
    let outbound = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let _ = peer_manager
                .send_msg_by_ip(
                    crate::packet::ZCPacket::new_with_payload(&mesh_packet),
                    IpAddr::V4(virtual_ip),
                    false,
                )
                .await;
            if let Ok(Some(packet)) =
                tokio::time::timeout(std::time::Duration::from_millis(20), from_runtime.recv())
                    .await
            {
                break packet;
            }
        }
    })
    .await
    .expect("mesh packet was not delivered before the first client packet");
    assert_eq!(&outbound[16..20], virtual_ip.octets().as_slice());
    let labels = LabelSet::new()
        .with_label_type(LabelType::NetworkName("portal-test".to_owned()))
        .with_label_type(LabelType::VpnPortalClient("alice".to_owned()));
    assert!(
        peer_manager
            .stats_manager()
            .get_metric(MetricName::VpnPortalClientBytesRx, &labels)
            .is_some_and(|metric| metric.value >= mesh_packet.len() as u64)
    );
    assert!(
        peer_manager
            .stats_manager()
            .get_metric(MetricName::VpnPortalClientPacketsRx, &labels)
            .is_some_and(|metric| metric.value >= 1)
    );

    endpoint_sender.send("portal://roamed".to_owned()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let status = statuses.read().await.get("alice").cloned().unwrap();
            if status.endpoint.as_deref() == Some("portal://roamed") {
                return;
            }
            assert!(
                !task.is_finished(),
                "portal session ended before publishing the roamed endpoint"
            );
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("roamed endpoint was not published");

    drop(to_runtime);
    task.await.unwrap();
    peer_manager.clear_resources().await;
}

#[tokio::test]
async fn portal_session_cancellation_runs_complete_cleanup() {
    let (peer_manager, _) = secure_network_runtime();
    peer_manager.run().await.unwrap();
    let config = PortalRuntimeConfig {
        clients: vec![client("alice", Ipv4Addr::new(10, 82, 0, 2), &["ops"])],
    };
    let statuses = Arc::new(RwLock::new(BTreeMap::from([(
        "alice".to_owned(),
        ClientStatus::default(),
    )])));
    let session_locks = Arc::new(RwLock::new(BTreeMap::from([(
        "alice".to_owned(),
        Arc::new(Mutex::new(())),
    )])));
    let (_to_runtime, from_client) = mpsc::channel(1);
    let (to_client, _from_runtime) = mpsc::channel(1);
    let (_endpoint_sender, endpoint) = tokio::sync::watch::channel("portal://alice".to_owned());
    let identity_private_key = [174u8; 32];
    let identity_public_key =
        *PublicKey::from(&StaticSecret::from(identity_private_key)).as_bytes();
    let session = PortalSession {
        client_name: "alice".to_owned(),
        endpoint,
        identity_private_key,
        from_client,
        to_client,
    };
    let cancel = CancellationToken::new();
    let events = Arc::new(RecordingEvents::default());
    let mut task = tokio::spawn(PortalModule::run_session(
        session,
        "portal://listener".parse().unwrap(),
        Arc::new(PortalSessions {
            network: peer_manager.clone(),
            config: Arc::new(StdRwLock::new(config)),
            statuses: statuses.clone(),
            session_locks,
            traffic_metrics: traffic_metrics(&peer_manager, &["alice"]),
            events: events.clone(),
            cancel: cancel.clone(),
        }),
    ));

    let attached_peer_id = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let status = statuses.read().await.get("alice").cloned().unwrap();
            if status.state == PortalClientState::Online {
                return status.peer_id.unwrap();
            }
            assert!(
                !task.is_finished(),
                "portal session ended before becoming online: {:?}",
                status.error
            );
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("portal session did not become online");
    assert!(
        peer_manager
            .credential_manager()
            .is_pubkey_trusted(&identity_public_key)
    );

    cancel.cancel();
    if tokio::time::timeout(std::time::Duration::from_secs(5), &mut task)
        .await
        .is_err()
    {
        task.abort();
        let _ = task.await;
        peer_manager.clear_resources().await;
        panic!("portal session did not stop after cancellation");
    }

    let status = statuses.read().await.get("alice").cloned().unwrap();
    assert_eq!(status.state, PortalClientState::Offline);
    assert!(status.peer_id.is_none());
    assert!(status.tunnel_ip.is_none());
    assert!(
        !peer_manager
            .get_peer_map()
            .has_direct_attached_peer(attached_peer_id)
    );
    assert!(
        !peer_manager
            .credential_manager()
            .is_pubkey_trusted(&identity_public_key)
    );
    {
        let events = events.0.lock().unwrap();
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event, CoreEvent::VpnPortalClientConnected { .. }))
                .count(),
            1
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event, CoreEvent::VpnPortalClientDisconnected { .. }))
                .count(),
            1
        );
    }
    peer_manager.clear_resources().await;
}

#[tokio::test]
async fn portal_session_survives_queue_full_and_stops_when_output_closes() {
    check_portal_session_queue_full(true).await;
}

#[tokio::test]
async fn portal_session_survives_queue_full_and_stops_on_send_error() {
    check_portal_session_queue_full(false).await;
}

async fn check_portal_session_queue_full(close_output: bool) {
    use crate::{
        packet::{PacketType, ZCPacket},
        peers::{PeerPacketFilter, PeerPacketFilterResult},
    };

    #[derive(Default)]
    struct PausedClientIngress {
        paused: AtomicBool,
        entered: Notify,
        resume: Notify,
        recovered: Notify,
    }

    #[async_trait]
    impl PeerPacketFilter for PausedClientIngress {
        async fn try_process_packet_from_peer(&self, packet: ZCPacket) -> PeerPacketFilterResult {
            if packet.peer_manager_header().unwrap().packet_type == PacketType::Data as u8 {
                if packet.payload().get(24..) == Some(b"done") {
                    self.recovered.notify_one();
                } else if !self.paused.swap(true, Ordering::SeqCst) {
                    self.entered.notify_one();
                    self.resume.notified().await;
                }
            }
            PeerPacketFilterResult::Pass(packet)
        }
    }

    let (peer_manager, _) = network_runtime();
    peer_manager.run().await.unwrap();
    let ingress = Arc::new(PausedClientIngress::default());
    peer_manager
        .add_packet_process_pipeline(Box::new(ingress.clone()))
        .await;
    let virtual_ip = Ipv4Addr::new(10, 82, 0, 2);
    let config = PortalRuntimeConfig {
        clients: vec![client("alice", virtual_ip, &["ops"])],
    };
    let statuses = Arc::new(RwLock::new(BTreeMap::from([(
        "alice".to_owned(),
        ClientStatus::default(),
    )])));
    let session_locks = Arc::new(RwLock::new(BTreeMap::from([(
        "alice".to_owned(),
        Arc::new(Mutex::new(())),
    )])));
    let (to_runtime, from_client) = mpsc::channel(1024);
    let (to_client, mut from_runtime) = mpsc::channel(1);
    let (_endpoint_sender, endpoint) = tokio::sync::watch::channel("portal://alice".to_owned());
    let session = PortalSession {
        client_name: "alice".to_owned(),
        endpoint,
        identity_private_key: [175u8; 32],
        from_client,
        to_client,
    };
    let events = Arc::new(RecordingEvents::default());
    let task = tokio::spawn(PortalModule::run_session(
        session,
        "portal://listener".parse().unwrap(),
        Arc::new(PortalSessions {
            network: peer_manager.clone(),
            config: Arc::new(StdRwLock::new(config)),
            statuses: statuses.clone(),
            session_locks,
            traffic_metrics: traffic_metrics(&peer_manager, &["alice"]),
            events: events.clone(),
            cancel: CancellationToken::new(),
        }),
    ));

    let client_packet = raw_ipv4(virtual_ip, Ipv4Addr::new(10, 82, 0, 1));
    to_runtime.send(client_packet.clone()).await.unwrap();
    let attached_peer_id = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let status = statuses.read().await.get("alice").cloned().unwrap();
            if status.state == PortalClientState::Online && status.tunnel_ip == Some(virtual_ip) {
                return status.peer_id.unwrap();
            }
            assert!(
                !task.is_finished(),
                "portal session ended before publishing its virtual address: {:?}",
                status.error
            );
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("portal session did not publish its virtual address");

    // 阻塞实际组网入口，使环形缓冲区、接收通道和节点连接队列逐个填满。
    let mut submitted = 1u64;
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if tokio::time::timeout(
                std::time::Duration::from_millis(20),
                ingress.entered.notified(),
            )
            .await
            .is_ok()
            {
                break;
            }
            to_runtime.send(client_packet.clone()).await.unwrap();
            submitted += 1;
        }
    })
    .await
    .expect("client packet did not reach the mesh");
    for _ in 0..to_runtime.capacity() {
        to_runtime.try_send(client_packet.clone()).unwrap();
        submitted += 1;
    }
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while to_runtime.capacity() != to_runtime.max_capacity() {
            assert!(
                !to_runtime.is_closed(),
                "queue full closed the portal session"
            );
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("portal stopped consuming client packets on queue full");
    assert!(
        !to_runtime.is_closed(),
        "queue full closed the portal session"
    );
    let status = statuses.read().await.get("alice").cloned().unwrap();
    assert_eq!(status.state, PortalClientState::Online);
    assert_eq!(status.peer_id, Some(attached_peer_id));
    assert_eq!(status.generation, 1);
    let labels = LabelSet::new()
        .with_label_type(LabelType::NetworkName("portal-test".to_owned()))
        .with_label_type(LabelType::VpnPortalClient("alice".to_owned()));
    let admitted = peer_manager
        .stats_manager()
        .get_metric(MetricName::VpnPortalClientPacketsTx, &labels)
        .unwrap()
        .value;
    assert!(
        admitted < submitted,
        "the burst did not cause queue rejection"
    );

    ingress.resume.notify_one();
    let mut recovered = client_packet.clone();
    recovered[24..].copy_from_slice(b"done");
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            to_runtime.send(recovered.clone()).await.unwrap();
            if tokio::time::timeout(
                std::time::Duration::from_millis(20),
                ingress.recovered.notified(),
            )
            .await
            .is_ok()
            {
                break;
            }
        }
    })
    .await
    .expect("same portal client could not send after the queue drained");
    let mesh_packet = raw_ipv4(Ipv4Addr::new(10, 82, 0, 1), virtual_ip);
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            peer_manager
                .send_msg_by_ip(
                    ZCPacket::new_with_payload(&mesh_packet),
                    IpAddr::V4(virtual_ip),
                    false,
                )
                .await
                .unwrap();
            if let Ok(Some(packet)) =
                tokio::time::timeout(std::time::Duration::from_millis(20), from_runtime.recv())
                    .await
            {
                assert_eq!(packet, mesh_packet);
                break;
            }
        }
    })
    .await
    .expect("same portal client could not receive after queue full");
    let admitted = peer_manager
        .stats_manager()
        .get_metric(MetricName::VpnPortalClientPacketsTx, &labels)
        .unwrap()
        .value;

    if close_output {
        drop(from_runtime);
    } else {
        // 包使用获分配的源地址，可通过入口检查；错误的总长度会使 AttachedPeerRuntime::send_packet 失败。
        let mut invalid = client_packet.clone();
        invalid[2..4].copy_from_slice(&0u16.to_be_bytes());
        to_runtime.send(invalid).await.unwrap();
    }
    if tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while !task.is_finished() {
            if close_output {
                let _ = peer_manager
                    .send_msg_by_ip(
                        crate::packet::ZCPacket::new_with_payload(&mesh_packet),
                        IpAddr::V4(virtual_ip),
                        false,
                    )
                    .await;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .is_err()
    {
        task.abort();
        let _ = task.await;
        peer_manager.clear_resources().await;
        panic!("portal session did not stop after a fatal I/O error");
    }
    task.await.unwrap();

    assert_eq!(
        peer_manager
            .stats_manager()
            .get_metric(MetricName::VpnPortalClientBytesTx, &labels)
            .unwrap()
            .value,
        admitted * client_packet.len() as u64
    );
    assert_eq!(
        peer_manager
            .stats_manager()
            .get_metric(MetricName::VpnPortalClientPacketsTx, &labels)
            .unwrap()
            .value,
        admitted
    );

    let status = statuses.read().await.get("alice").cloned().unwrap();
    assert_eq!(status.state, PortalClientState::Offline);
    assert!(status.peer_id.is_none());
    assert!(
        !peer_manager
            .get_peer_map()
            .has_direct_attached_peer(attached_peer_id)
    );
    assert_eq!(
        events
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|event| matches!(event, CoreEvent::VpnPortalClientDisconnected { .. }))
            .count(),
        1
    );
    peer_manager.clear_resources().await;
}

#[tokio::test]
async fn portal_start_does_not_accept_before_all_listeners_are_ready() {
    let (peer_manager, runtime_config) = network_runtime();
    let first_accept_calls = Arc::new(AtomicUsize::new(0));
    let second_listening = Arc::new(Notify::new());
    let fail_second = Arc::new(Notify::new());
    let host = StaticPortalHost::new(vec![
        Box::new(PendingPortalListener {
            url: "test://127.0.0.1:10001".parse().unwrap(),
            accept_calls: first_accept_calls.clone(),
        }),
        Box::new(FailingListenPortalListener {
            url: "test://127.0.0.1:10002".parse().unwrap(),
            listening: second_listening.clone(),
            fail: fail_second.clone(),
        }),
    ]);
    let events = Arc::new(RecordingEvents::default());
    let module = PortalModule::new(
        peer_manager.clone(),
        peer_manager.stats_manager(),
        runtime_config,
        Some(PortalRuntimeConfig {
            clients: vec![client("alice", Ipv4Addr::new(10, 82, 0, 2), &["ops"])],
        }),
        Some(host),
        events.clone(),
    )
    .unwrap();
    let start = tokio::spawn({
        let module = module.clone();
        async move { module.start().await }
    });
    second_listening.notified().await;

    let accepted_before_failure =
        tokio::time::timeout(std::time::Duration::from_millis(50), async {
            while first_accept_calls.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok();
    fail_second.notify_one();

    let error = start.await.unwrap().unwrap_err();
    assert!(error.to_string().contains("listener setup failed"));
    assert!(
        !accepted_before_failure,
        "an earlier listener accepted before startup completed"
    );
    assert!(module.runtime.lock().await.is_none());
    assert!(
        events
            .0
            .lock()
            .unwrap()
            .iter()
            .all(|event| !matches!(event, CoreEvent::VpnPortalStarted(_)))
    );
    peer_manager.clear_resources().await;
}

#[tokio::test]
async fn portal_started_event_observes_installed_runtime() {
    let (peer_manager, runtime_config) = network_runtime();
    let events = Arc::new(RuntimeObservingEvents::default());
    let module = PortalModule::new(
        peer_manager.clone(),
        peer_manager.stats_manager(),
        runtime_config,
        Some(PortalRuntimeConfig {
            clients: vec![client("alice", Ipv4Addr::new(10, 82, 0, 2), &["ops"])],
        }),
        Some(StaticPortalHost::new(vec![Box::new(
            PendingPortalListener {
                url: "test://127.0.0.1:10003".parse().unwrap(),
                accept_calls: Arc::new(AtomicUsize::new(0)),
            },
        )])),
        events.clone(),
    )
    .unwrap();
    *events.module.lock().unwrap() = Arc::downgrade(&module);

    module.start().await.unwrap();

    assert!(
        events.runtime_visible_on_start.load(Ordering::SeqCst),
        "VpnPortalStarted was emitted before runtime installation"
    );
    module.stop().await;
    peer_manager.clear_resources().await;
}

#[tokio::test]
async fn portal_client_config_routes_its_own_network_not_the_host_network() {
    let (peer_manager, runtime_config) = network_runtime();
    let module = PortalModule::new(
        peer_manager.clone(),
        peer_manager.stats_manager(),
        runtime_config,
        Some(PortalRuntimeConfig {
            clients: vec![PortalClientConfig {
                name: "alice".to_owned(),
                virtual_ip: "10.90.0.2/16".parse().unwrap(),
                groups: vec!["ops".to_owned()],
            }],
        }),
        Some(StaticPortalHost::new(vec![Box::new(
            PendingPortalListener {
                url: "test://127.0.0.1:10004".parse().unwrap(),
                accept_calls: Arc::new(AtomicUsize::new(0)),
            },
        )])),
        Arc::new(()),
    )
    .unwrap();

    module.start().await.unwrap();
    let snapshot = module.info_snapshot().await;

    assert!(snapshot.clients[0].client_config.contains("10.90.0.2"));
    assert!(snapshot.clients[0].client_config.contains("10.90.0.0/16"));
    assert!(!snapshot.clients[0].client_config.contains("10.82.0.0/24"));
    module.stop().await;
    peer_manager.clear_resources().await;
}

#[tokio::test]
async fn portal_restarts_after_listener_accept_failure() {
    let (peer_manager, runtime_config) = network_runtime();
    let host = Arc::new(RestartingPortalHost {
        starts: AtomicUsize::new(0),
        accept_calls: Arc::new(AtomicUsize::new(0)),
    });
    let module = PortalModule::new(
        peer_manager.clone(),
        peer_manager.stats_manager(),
        runtime_config,
        Some(PortalRuntimeConfig {
            clients: vec![client("alice", Ipv4Addr::new(10, 82, 0, 2), &["ops"])],
        }),
        Some(host.clone()),
        Arc::new(()),
    )
    .unwrap();
    module.start().await.unwrap();

    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        loop {
            if module.info_snapshot().await.listener.is_none() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("failed listener remained reported as active");

    module.start().await.unwrap();

    assert_eq!(host.starts.load(Ordering::SeqCst), 2);
    assert_eq!(
        module.info_snapshot().await.listener.as_deref(),
        Some("test://127.0.0.1:10001")
    );
    module.stop().await;
    peer_manager.clear_resources().await;
}

#[tokio::test]
async fn session_io_cancellation_aborts_blocked_packet_directions() {
    let drops = Arc::new(AtomicUsize::new(0));
    let blocked_task = |drops: Arc<AtomicUsize>| {
        tokio::spawn(async move {
            let _drop_counter = TaskDropCounter(drops);
            pending::<()>().await;
        })
    };
    let client_to_mesh = blocked_task(drops.clone());
    let mesh_to_client = blocked_task(drops.clone());
    let (_endpoint_sender, endpoint) = watch::channel("test://127.0.0.1:10004".to_owned());
    let statuses = Arc::new(RwLock::new(BTreeMap::from([(
        "alice".to_owned(),
        ClientStatus {
            generation: 1,
            ..Default::default()
        },
    )])));
    let cancel = CancellationToken::new();
    let supervisor = tokio::spawn(PortalModule::<PeerManagerCore>::supervise_session_io(
        endpoint,
        statuses,
        "alice".to_owned(),
        1,
        cancel.clone(),
        client_to_mesh,
        mesh_to_client,
    ));
    tokio::task::yield_now().await;

    cancel.cancel();

    tokio::time::timeout(std::time::Duration::from_secs(1), supervisor)
        .await
        .expect("session I/O supervisor ignored cancellation")
        .unwrap();
    assert_eq!(drops.load(Ordering::SeqCst), 2);
}

#[test]
fn client_names_are_dns_safe() {
    assert!(validate_client_name("laptop-1").is_ok());
    assert!(validate_client_name("-laptop").is_err());
    assert!(validate_client_name("laptop_1").is_err());
    assert!(validate_client_name("").is_err());
}

#[derive(Default)]
struct RecordingPortalHost {
    updates: StdMutex<Vec<Vec<PortalClientConfig>>>,
}

impl RecordingPortalHost {
    fn recorded(&self) -> Vec<Vec<PortalClientConfig>> {
        self.updates.lock().unwrap().clone()
    }
}

#[async_trait]
impl PortalHost for RecordingPortalHost {
    async fn start_listeners(&self) -> anyhow::Result<Vec<PortalListener>> {
        anyhow::bail!("recording host never starts listeners")
    }

    fn name(&self) -> String {
        "recording".to_owned()
    }

    fn render_client_config(&self, plan: &PortalClientConfigPlan) -> String {
        format!("config:{}", plan.name)
    }

    async fn update_clients(&self, clients: &[PortalClientConfig]) -> anyhow::Result<()> {
        self.updates.lock().unwrap().push(clients.to_vec());
        Ok(())
    }
}

fn portal_module_with_recording_host(
    initial: PortalRuntimeConfig,
) -> (
    Arc<PortalModule<PeerManagerCore>>,
    Arc<RecordingPortalHost>,
    CoreRuntimeConfigStore,
) {
    let (peer_manager, runtime_config) = network_runtime();
    let host = Arc::new(RecordingPortalHost::default());
    let module = PortalModule::new(
        peer_manager.clone(),
        peer_manager.stats_manager(),
        runtime_config.clone(),
        Some(initial),
        Some(host.clone()),
        Arc::new(()),
    )
    .unwrap();
    (module, host, runtime_config)
}

#[tokio::test]
async fn portal_module_update_clients_rejects_invalid_sets() {
    let (module, _host, runtime_config) = portal_module_with_recording_host(PortalRuntimeConfig {
        clients: vec![client("alice", Ipv4Addr::new(10, 82, 0, 2), &["ops"])],
    });
    let runtime = runtime_config.snapshot();

    let duplicate = module
        .update_clients(
            vec![
                client("bob", Ipv4Addr::new(10, 82, 0, 3), &["ops"]),
                client("bob", Ipv4Addr::new(10, 82, 0, 4), &["ops"]),
            ],
            runtime.as_ref(),
        )
        .await
        .unwrap_err();
    assert!(
        duplicate
            .to_string()
            .contains("duplicate VPN portal client name")
    );

    let unknown_group = module
        .update_clients(
            vec![client("bob", Ipv4Addr::new(10, 82, 0, 3), &["missing"])],
            runtime.as_ref(),
        )
        .await
        .unwrap_err();
    assert!(unknown_group.to_string().contains("unknown ACL group"));

    // 运行中的配置更新可以移除所有客户端。
    let applied = module
        .update_clients(Vec::new(), runtime.as_ref())
        .await
        .unwrap();
    assert!(applied.is_empty());
}

#[tokio::test]
async fn portal_module_update_clients_replaces_shared_state_and_notifies_host() {
    let (module, host, runtime_config) = portal_module_with_recording_host(PortalRuntimeConfig {
        clients: vec![client("alice", Ipv4Addr::new(10, 82, 0, 2), &["ops"])],
    });

    let applied = module
        .update_clients(
            vec![client("bob", Ipv4Addr::new(10, 82, 0, 3), &["ops"])],
            runtime_config.snapshot().as_ref(),
        )
        .await
        .unwrap();
    assert_eq!(applied.len(), 1);
    assert_eq!(applied[0].name, "bob");

    let recorded = host.recorded();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].len(), 1);
    assert_eq!(recorded[0][0].name, "bob");

    let snapshot = module.info_snapshot().await;
    assert_eq!(snapshot.clients.len(), 1);
    assert_eq!(snapshot.clients[0].name, "bob");
}

#[tokio::test]
async fn portal_module_update_clients_requires_configured_portal() {
    let (peer_manager, runtime_config) = network_runtime();
    let module = PortalModule::new(
        peer_manager.clone(),
        peer_manager.stats_manager(),
        runtime_config.clone(),
        None,
        None,
        Arc::new(()),
    )
    .unwrap();
    let error = module
        .update_clients(
            vec![client("alice", Ipv4Addr::new(10, 82, 0, 2), &["ops"])],
            runtime_config.snapshot().as_ref(),
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("not configured"));
}
