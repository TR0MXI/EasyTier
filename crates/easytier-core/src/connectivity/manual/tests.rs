use crate::host::dns::DnsQuery;
use parking_lot::Mutex;
use std::net::Ipv6Addr;

use crate::socket::udp::{UdpSessionMode, UdpSessionProtocol};

use super::dialer::*;
use super::retry::*;
use super::*;
use crate::{
    connectivity::{
        peer::ManagedIpv6Lookup,
        resolve_url_addrs,
        transport::{ConnectedTransport, IpTransport},
    },
    foundation::time::Instant,
    host::dns::DnsResolver,
    tunnel::TunnelError,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
};

fn insert_idle_connector(state: &ManualConnectorState, url: &Url) {
    state
        .entries
        .lock()
        .insert(url.clone(), ConnectorEntry::default());
}

fn reserve_pending_connector(state: &Arc<ManualConnectorState>, url: &Url) -> ReconnectReservation {
    let mut entries = state.entries.lock();
    let entry = entries
        .get_mut(url)
        .expect("connector must exist before reserving");
    assert_eq!(entry.phase, ConnectorPhase::Idle);
    entry.phase = ConnectorPhase::Reconnecting;
    ReconnectReservation::new(state.clone(), url.clone())
}

fn assert_connector_is_pending(state: &ManualConnectorState, url: &Url) {
    assert_eq!(
        state.entries.lock().get(url).map(|entry| entry.phase),
        Some(ConnectorPhase::Idle)
    );
}

#[tokio::test(start_paused = true)]
async fn reconnect_loop_exits_when_its_peer_is_dropped() {
    use crate::{
        config::{PeerConnId, PeerId},
        connectivity::protocol::CoreClientProtocolUpgrader,
        host::testkit::{TestDns, TestHost},
    };

    struct ConnectedPeer;
    impl ManagedIpv6Lookup for ConnectedPeer {
        async fn is_easytier_managed_ipv6(&self, _: &Ipv6Addr) -> bool {
            unreachable!("connected URL should not be dialed")
        }
    }
    impl ManualConnectorPeer for ConnectedPeer {
        fn is_client_url_alive(&self, _: &Url) -> bool {
            true
        }

        async fn admit_manual_tunnel(
            &self,
            _: Box<dyn Tunnel>,
        ) -> anyhow::Result<(PeerId, PeerConnId)> {
            unreachable!("connected URL should not be dialed")
        }
    }

    let peer = Arc::new(ConnectedPeer);
    let manager = ManualConnectorManager::new(
        Arc::downgrade(&peer),
        ManualTunnelConnector::new(
            Arc::new(TestHost::default()),
            Arc::new(TestDns),
            Arc::new(ChainedEndpointResolver),
            Arc::new(CoreClientProtocolUpgrader::new(Default::default())),
            Default::default(),
            Arc::default(),
        ),
        Arc::new(()),
    );
    manager
        .add_connector("tcp://127.0.0.1:11010".parse().unwrap())
        .unwrap();
    manager.start();
    tokio::task::yield_now().await;
    assert_eq!(
        manager.list_connectors()[0].status,
        ManualConnectorStatus::Connected
    );
    let task = manager.task.lock().take().unwrap();
    assert!(!task.handle.is_finished());
    drop(peer);
    tokio::time::timeout(Duration::from_secs(2), task.handle)
        .await
        .expect("reconnect loop must exit on the next tick")
        .unwrap();
    assert_eq!(
        manager.list_connectors()[0].status,
        ManualConnectorStatus::Disconnected
    );
}

#[tokio::test(start_paused = true)]
async fn offline_connector_backs_off_independently_until_recovery() {
    let state = Arc::new(ManualConnectorState::default());
    let peer: Url = "tcp://127.0.0.1:11010".parse().unwrap();
    let other: Url = "tcp://127.0.0.1:11011".parse().unwrap();
    let tick = Duration::from_secs(1);
    let due = || take_dead_connectors_for_reconnect(&state, |_| false);
    let finish = |url: &Url, result| {
        ReconnectReservation::new(state.clone(), url.clone()).record_result(result, tick);
    };
    insert_idle_connector(&state, &peer);
    assert_eq!(due(), BTreeSet::from([peer.clone()]));
    for seconds in [1u64, 2, 4, 8, 16, 32, 60, 60] {
        finish(&peer, Err(anyhow::anyhow!("offline")));
        if seconds == 8 {
            insert_idle_connector(&state, &other);
            assert_eq!(due(), BTreeSet::from([other.clone()]));
            finish(&other, Ok(()));
        }
        let due_peer = || take_dead_connectors_for_reconnect(&state, |url| url == &other);
        let base_ms = seconds * 1000;
        let min_ms = base_ms - base_ms / 4;
        let max_ms = base_ms + base_ms / 4;
        if min_ms > 1 {
            tokio::time::advance(Duration::from_millis(min_ms - 1)).await;
            assert!(due_peer().is_empty());
            tokio::time::advance(Duration::from_millis(max_ms - (min_ms - 1))).await;
        } else {
            tokio::time::advance(Duration::from_millis(max_ms)).await;
        }
        assert_eq!(due_peer(), BTreeSet::from([peer.clone()]));
    }
    finish(&peer, Ok(()));
    let due_peer = || take_dead_connectors_for_reconnect(&state, |url| url == &other);
    assert_eq!(due_peer(), BTreeSet::from([peer.clone()]));
    finish(&peer, Err(anyhow::anyhow!("offline again")));
    tokio::time::advance(Duration::from_millis(1250)).await;
    assert_eq!(due_peer(), BTreeSet::from([peer]));
}

#[tokio::test]
async fn resolve_remote_addr_falls_back_to_ipv4_when_ipv6_route_unreachable() {
    use crate::host::connector::ManualInterfaceAddrs;
    use crate::socket::{
        tcp::{TcpConnectOptions, VirtualTcpSocketFactory},
        udp::{UdpBindOptions, VirtualUdpSocketFactory},
    };

    struct Ipv4OnlyHost;
    #[async_trait]
    impl VirtualTcpSocketFactory for Ipv4OnlyHost {
        type Socket = crate::host::testkit::TestTcpSocket;
        async fn connect_tcp(&self, _: TcpConnectOptions) -> anyhow::Result<Self::Socket> {
            unreachable!()
        }
    }
    #[async_trait]
    impl VirtualUdpSocketFactory for Ipv4OnlyHost {
        type Socket = crate::host::testkit::TestUdpSocket;
        async fn bind_udp(&self, _: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
            unreachable!()
        }
    }
    #[async_trait]
    impl ManualConnectorHost for Ipv4OnlyHost {
        async fn local_addr_for_remote(
            &self,
            remote_addr: SocketAddr,
            _context: SocketContext,
        ) -> anyhow::Result<SocketAddr> {
            if remote_addr.is_ipv6() {
                anyhow::bail!("network is unreachable (ENETUNREACH)");
            }
            Ok("192.168.1.2:0".parse().unwrap())
        }
        async fn interface_addrs(&self) -> anyhow::Result<ManualInterfaceAddrs> {
            Ok(ManualInterfaceAddrs {
                interface_ipv4s: Vec::new(),
                interface_ipv6s: Vec::new(),
                public_ipv6: None,
            })
        }
    }
    let dns = StaticDnsResolver {
        ips: vec![
            "2001:db8::1".parse().unwrap(),
            "198.51.100.42".parse().unwrap(),
        ],
        queries: Mutex::new(Vec::new()),
    };
    let resolved = resolve_remote_addr(
        &(),
        &Ipv4OnlyHost,
        &dns,
        &"tcp://dual.example:11010".parse().unwrap(),
        11010,
        SocketContext::default().with_ip_version(IpVersion::Both),
    )
    .await
    .unwrap();
    assert_eq!(resolved, "198.51.100.42:11010".parse().unwrap());
}

#[test]
fn happy_eyeballs_interleaves_v6_and_v4_and_deduplicates() {
    let addrs = vec![
        "198.51.100.1:11010".parse().unwrap(),
        "198.51.100.2:11010".parse().unwrap(),
        "[2001:db8::1]:11010".parse().unwrap(),
        "[2001:db8::1]:11010".parse().unwrap(),
        "[2001:db8::2]:11010".parse().unwrap(),
    ];
    let ordered = interleave_happy_eyeballs(addrs, 6);
    assert_eq!(
        ordered,
        vec![
            "[2001:db8::1]:11010".parse::<SocketAddr>().unwrap(),
            "198.51.100.1:11010".parse().unwrap(),
            "[2001:db8::2]:11010".parse().unwrap(),
            "198.51.100.2:11010".parse().unwrap(),
        ]
    );
}

#[test]
fn idn_normalization_covers_connector_schemes_and_url_round_trips() {
    let cases = [
        ("example.com", "example.com"),
        ("test.org:8080/path", "test.org:8080/path"),
        ("räksmörgås.nu", "xn--rksmrgs-5wao1o.nu"),
        ("中文.测试", "xn--fiq228c.xn--0zwm56d"),
        ("räksmörgås.nu:8080", "xn--rksmrgs-5wao1o.nu:8080"),
        ("例子.测试/path", "xn--fsqu00a.xn--0zwm56d/path"),
        ("中文.测试:9000/api", "xn--fiq228c.xn--0zwm56d:9000/api"),
        ("räksmörgås.nu:8080/path", "xn--rksmrgs-5wao1o.nu:8080/path"),
        (
            "中文.测试:8000/用户/管理",
            "xn--fiq228c.xn--0zwm56d:8000/%E7%94%A8%E6%88%B7/%E7%AE%A1%E7%90%86",
        ),
        ("[2001:db8::1]:8080", "[2001:db8::1]:8080"),
        ("[2001:db8::1]/path", "[2001:db8::1]/path"),
        (
            "[2001:db8::1]/路径/资源",
            "[2001:db8::1]/%E8%B7%AF%E5%BE%84/%E8%B5%84%E6%BA%90",
        ),
    ];
    let schemes = ["tcp", "udp", "ws", "wss", "wg", "quic", "http", "https"];

    for (host_part, expected_host_part) in cases {
        for scheme in schemes {
            for round_trip in [false, true] {
                let input = Url::parse(&format!("{scheme}://{host_part}")).unwrap();
                let input = if round_trip {
                    input.to_string().parse().unwrap()
                } else {
                    input
                };
                let actual = convert_idn_to_ascii(input.clone()).unwrap().to_string();
                let mut expected = format!("{scheme}://{expected_host_part}");
                if input.is_special() && actual.ends_with('/') && !expected_host_part.ends_with('/')
                {
                    expected.push('/');
                }
                assert_eq!(actual, expected, "scheme={scheme}, input={host_part}");
            }
        }
    }
}

struct StaticDnsResolver {
    ips: Vec<IpAddr>,
    queries: Mutex<Vec<DnsQuery>>,
}

struct ChainedEndpointResolver;

struct CyclingEndpointResolver;

struct PlainRedirectChainResolver;

#[async_trait]
impl ManualEndpointResolver for ChainedEndpointResolver {
    async fn resolve_endpoint(&self, url: &Url) -> anyhow::Result<Url> {
        match url.scheme() {
            "http" => Ok("txt://discovery.example".parse().unwrap()),
            "txt" => Ok("tcp://peer.example:12000".parse().unwrap()),
            scheme => anyhow::bail!("unexpected endpoint scheme: {scheme}"),
        }
    }
}

#[async_trait]
impl ManualEndpointResolver for PlainRedirectChainResolver {
    async fn resolve_endpoint(&self, url: &Url) -> anyhow::Result<Url> {
        match url.as_str() {
            "https://alias.example/" => Ok("https://discovery.example/".parse().unwrap()),
            "https://discovery.example/" => Ok("txt://discovery.example".parse().unwrap()),
            "txt://discovery.example" => Ok("tcp://peer.example:12000".parse().unwrap()),
            url => anyhow::bail!("unexpected endpoint URL: {url}"),
        }
    }
}

#[async_trait]
impl ManualEndpointResolver for CyclingEndpointResolver {
    async fn resolve_endpoint(&self, url: &Url) -> anyhow::Result<Url> {
        Ok(url.clone())
    }
}

#[async_trait]
impl DnsResolver for StaticDnsResolver {
    async fn resolve(&self, query: DnsQuery) -> anyhow::Result<Vec<IpAddr>> {
        self.queries.lock().push(query);
        Ok(self.ips.clone())
    }
}

#[test]
fn manual_transport_maps_ip_protocols_to_their_socket_boundary() {
    let cases = [
        (
            "tcp://127.0.0.1:1",
            ManualTransport::Ip(IpTransport::Tcp(TcpSocketPurpose::ManualConnect)),
        ),
        (
            "ws://127.0.0.1:1",
            ManualTransport::Ip(IpTransport::Tcp(TcpSocketPurpose::ManualConnect)),
        ),
        (
            "wss://127.0.0.1:1",
            ManualTransport::Ip(IpTransport::Tcp(TcpSocketPurpose::ManualConnect)),
        ),
        (
            "faketcp://127.0.0.1:1",
            ManualTransport::Ip(IpTransport::Tcp(TcpSocketPurpose::FakeTcp)),
        ),
        (
            "udp://127.0.0.1:1",
            ManualTransport::Ip(IpTransport::Udp(UdpSessionMode::EasyTierMux)),
        ),
        (
            "wg://127.0.0.1:1",
            ManualTransport::Ip(IpTransport::Udp(UdpSessionMode::Classified(
                UdpSessionProtocol::WireGuard,
            ))),
        ),
        (
            "quic://127.0.0.1:1",
            ManualTransport::Ip(IpTransport::Udp(UdpSessionMode::Classified(
                UdpSessionProtocol::Quic,
            ))),
        ),
        ("ring://local", ManualTransport::ByteStream),
        ("unix:///tmp/easytier.sock", ManualTransport::ByteStream),
    ];

    for (url, expected) in cases {
        assert_eq!(
            ManualTransport::from_url(&url.parse().unwrap()).unwrap(),
            expected
        );
    }
    assert!(ManualTransport::from_url(&"http://127.0.0.1:1".parse().unwrap()).is_err());
    assert!(validate_manual_url(&"http://127.0.0.1:1".parse().unwrap()).is_ok());
}

#[tokio::test]
async fn manual_endpoint_resolution_preserves_the_discovery_chain() {
    let endpoint = resolve_manual_endpoint(
        &ChainedEndpointResolver,
        "http://discovery.example".parse().unwrap(),
    )
    .await
    .unwrap();

    assert_eq!(endpoint.url.as_str(), "tcp://peer.example:12000");
    assert_eq!(endpoint.tunnel_prefixes, ["http", "txt"]);
}

#[tokio::test]
async fn manual_endpoint_resolution_follows_plain_http_redirects() {
    // 模拟域名迁移时 CDN 别名返回 308 的情形，解析循环应跟随另一个 HTTPS 地址直到取得最终节点地址。
    let endpoint = resolve_manual_endpoint(
        &PlainRedirectChainResolver,
        "https://alias.example/".parse().unwrap(),
    )
    .await
    .unwrap();

    assert_eq!(endpoint.url.as_str(), "tcp://peer.example:12000");
    assert_eq!(endpoint.tunnel_prefixes, ["https", "https", "txt"]);
}

#[tokio::test]
async fn manual_endpoint_resolution_rejects_cycles() {
    let error = resolve_manual_endpoint(
        &CyclingEndpointResolver,
        "http://discovery.example".parse().unwrap(),
    )
    .await
    .unwrap_err();

    assert!(error.to_string().contains("cycle detected"));
}

#[test]
fn external_protocol_and_discovery_timeouts_are_explicit() {
    struct Protocol;

    #[async_trait]
    impl ClientProtocolUpgrader<()> for Protocol {
        fn supports_scheme(&self, scheme: &str) -> bool {
            scheme == "external"
        }

        fn connect_timeout(&self, scheme: &str) -> Option<Duration> {
            (scheme == "external").then_some(Duration::from_secs(20))
        }

        async fn upgrade_client(
            &self,
            _connected: ConnectedTransport<()>,
            _requested_url: Url,
        ) -> anyhow::Result<Box<dyn Tunnel>> {
            unreachable!()
        }
    }

    let options = ManualConnectorOptions::default();
    assert_eq!(
        options.connect_timeout(&"external://127.0.0.1".parse().unwrap(), &Protocol),
        Duration::from_secs(20)
    );
    assert_eq!(
        options.connect_timeout(&"txt://example.com".parse().unwrap(), &Protocol),
        Duration::from_secs(20)
    );
    assert_eq!(
        options.connect_timeout(&"tcp://127.0.0.1".parse().unwrap(), &Protocol),
        Duration::from_secs(2)
    );
}

#[tokio::test]
async fn literal_urls_bypass_dns_and_keep_port_and_family_filters() {
    let resolver = StaticDnsResolver {
        ips: Vec::new(),
        queries: Mutex::new(Vec::new()),
    };
    for (url, expected) in [
        ("tcp://192.168.10.2", "192.168.10.2:11010"),
        ("udp://0.0.0.0:12000", "0.0.0.0:12000"),
        ("ws://198.51.100.2:12000", "198.51.100.2:12000"),
        ("tcp://[2001:db8::1]", "[2001:db8::1]:11010"),
    ] {
        let url: Url = url.parse().unwrap();
        let expected: SocketAddr = expected.parse().unwrap();
        for ip_version in [IpVersion::Both, IpVersion::V4, IpVersion::V6] {
            let result = resolve_url_addrs(
                &url,
                11010,
                SocketContext::default().with_ip_version(ip_version),
                &resolver,
            )
            .await;
            if matches!(ip_version, IpVersion::Both)
                || matches!(ip_version, IpVersion::V4) == expected.is_ipv4()
            {
                assert_eq!(result.unwrap(), [expected]);
            } else {
                assert!(matches!(
                    result.unwrap_err().downcast_ref::<TunnelError>(),
                    Some(TunnelError::NoDnsRecordFound(version)) if *version == ip_version
                ));
            }
        }
    }
    assert!(resolver.queries.lock().is_empty());
}

#[tokio::test]
async fn resolver_receives_instance_socket_context_and_filters_family() {
    let resolver = StaticDnsResolver {
        ips: vec![IpAddr::from([127, 0, 0, 1]), Ipv6Addr::LOCALHOST.into()],
        queries: Mutex::new(Vec::new()),
    };
    let url: Url = "udp://example.com:12000".parse().unwrap();

    let addrs = resolve_url_addrs(
        &url,
        crate::tunnel::protocol::protocol_default_port("tcp").unwrap(),
        SocketContext::default()
            .with_ip_version(IpVersion::V6)
            .with_socket_mark(Some(7)),
        &resolver,
    )
    .await
    .unwrap();

    assert_eq!(addrs, vec!["[::1]:12000".parse().unwrap()]);
    assert_eq!(
        resolver.queries.lock().as_slice(),
        &[DnsQuery::new(
            "example.com",
            SocketContext {
                ip_version: IpVersion::V6,
                socket_mark: Some(7),
                netns: None,
            }
        )]
    );
}

#[tokio::test]
async fn timeout_budget_reports_the_active_stage() {
    let error = with_timeout_budget(
        "connect",
        Instant::now(),
        Duration::from_millis(1),
        std::future::pending::<anyhow::Result<()>>(),
    )
    .await
    .unwrap_err();

    assert!(error.to_string().contains("connect timeout after"));
}

#[test]
fn interrupted_reconnects_return_to_the_pending_set_unless_removed() {
    let state = ManualConnectorState::default();
    let retained: Url = "tcp://127.0.0.1:11010".parse().unwrap();
    let deleted: Url = "udp://127.0.0.1:11010".parse().unwrap();
    {
        let mut entries = state.entries.lock();
        entries.insert(
            retained.clone(),
            ConnectorEntry {
                phase: ConnectorPhase::Reconnecting,
                retry: None,
            },
        );
        entries.insert(
            deleted.clone(),
            ConnectorEntry {
                phase: ConnectorPhase::RemovedWhileReconnecting,
                retry: None,
            },
        );
    }

    restore_interrupted_connectors(&state);
    restore_interrupted_connectors(&state);

    let entries = state.entries.lock();
    assert_eq!(
        entries.get(&retained).map(|entry| entry.phase),
        Some(ConnectorPhase::Idle)
    );
    assert!(!entries.contains_key(&deleted));
}

#[test]
fn reconnect_reservation_restores_connector_on_normal_drop() {
    let state = Arc::new(ManualConnectorState::default());
    let url: Url = "tcp://127.0.0.1:11010".parse().unwrap();
    insert_idle_connector(&state, &url);

    let reservation = reserve_pending_connector(&state, &url);
    assert_eq!(
        state.entries.lock().get(&url).map(|entry| entry.phase),
        Some(ConnectorPhase::Reconnecting)
    );

    drop(reservation);

    assert_connector_is_pending(&state, &url);
}

#[tokio::test]
async fn reconnect_reservation_restores_connector_after_attempt_panic() {
    let state = Arc::new(ManualConnectorState::default());
    let url: Url = "tcp://127.0.0.1:11010".parse().unwrap();
    insert_idle_connector(&state, &url);
    let reservation = reserve_pending_connector(&state, &url);

    let task = tokio::spawn(async move {
        let _reservation = reservation;
        panic!("reconnect attempt panic");
    });
    assert!(task.await.unwrap_err().is_panic());
    assert_connector_is_pending(&state, &url);

    let retry_reservation = reserve_pending_connector(&state, &url);
    drop(retry_reservation);
    assert_connector_is_pending(&state, &url);
}

#[tokio::test]
async fn reconnect_reservation_restores_connector_after_attempt_abort() {
    let state = Arc::new(ManualConnectorState::default());
    let url: Url = "tcp://127.0.0.1:11010".parse().unwrap();
    insert_idle_connector(&state, &url);
    let reservation = reserve_pending_connector(&state, &url);
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();

    let task = tokio::spawn(async move {
        let _reservation = reservation;
        let _ = started_tx.send(());
        std::future::pending::<()>().await;
    });
    started_rx.await.unwrap();
    task.abort();

    assert!(task.await.unwrap_err().is_cancelled());
    assert_connector_is_pending(&state, &url);

    let retry_reservation = reserve_pending_connector(&state, &url);
    drop(retry_reservation);
    assert_connector_is_pending(&state, &url);
}

#[test]
fn reconnect_reservation_does_not_restore_removed_connector() {
    let state = Arc::new(ManualConnectorState::default());
    let url: Url = "tcp://127.0.0.1:11010".parse().unwrap();
    insert_idle_connector(&state, &url);
    let reservation = reserve_pending_connector(&state, &url);
    state.entries.lock().get_mut(&url).unwrap().phase = ConnectorPhase::RemovedWhileReconnecting;

    drop(reservation);

    assert!(!state.entries.lock().contains_key(&url));
}
