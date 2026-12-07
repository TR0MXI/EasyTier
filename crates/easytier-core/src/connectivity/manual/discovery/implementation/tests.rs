use crate::{
    host::dns::DnsSrvRecord,
    socket::{IpVersion, SocketContext, tcp::TcpBindOptions},
};
use std::time::Duration;
use std::{
    collections::VecDeque,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::Mutex,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite};

use async_trait::async_trait;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream, ReadBuf};

use crate::connectivity::manual::resolve_manual_endpoint;
use crate::socket::tcp::{TcpConnectOptions, VirtualTcpSocket, VirtualTcpSocketFactory};

use super::*;

struct HttpTestSocket {
    stream: DuplexStream,
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
}

impl AsyncRead for HttpTestSocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for HttpTestSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl VirtualTcpSocket for HttpTestSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.peer_addr)
    }
}

struct HttpTestHost {
    stream: Mutex<Option<DuplexStream>>,
    connects: Mutex<Vec<TcpConnectOptions>>,
}

#[async_trait]
impl VirtualTcpSocketFactory for HttpTestHost {
    type Socket = HttpTestSocket;

    async fn connect_tcp(&self, options: TcpConnectOptions) -> anyhow::Result<Self::Socket> {
        self.connects.lock().unwrap().push(options.clone());
        let stream = self
            .stream
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| anyhow::anyhow!("test socket already connected"))?;
        Ok(HttpTestSocket {
            stream,
            local_addr: "192.0.2.2:40000".parse().unwrap(),
            peer_addr: options.remote_addr,
        })
    }
}

struct HttpTestDns {
    queries: Mutex<Vec<DnsQuery>>,
}

struct SequentialTestHost {
    streams: Mutex<VecDeque<DuplexStream>>,
    connects: Mutex<Vec<TcpConnectOptions>>,
}

#[async_trait]
impl VirtualTcpSocketFactory for SequentialTestHost {
    type Socket = HttpTestSocket;

    async fn connect_tcp(&self, options: TcpConnectOptions) -> anyhow::Result<Self::Socket> {
        self.connects.lock().unwrap().push(options.clone());
        let stream = self
            .streams
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| anyhow::anyhow!("test socket already connected"))?;
        Ok(HttpTestSocket {
            stream,
            local_addr: "192.0.2.2:40000".parse().unwrap(),
            peer_addr: options.remote_addr,
        })
    }
}

#[async_trait]
impl DnsResolver for HttpTestDns {
    async fn resolve(&self, query: DnsQuery) -> anyhow::Result<Vec<IpAddr>> {
        self.queries.lock().unwrap().push(query);
        Ok(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))])
    }
}

#[tokio::test]
async fn http_fetch_uses_host_dns_and_socket_while_core_drives_io() {
    let (client, mut server) = tokio::io::duplex(8192);
    let host = Arc::new(HttpTestHost {
        stream: Mutex::new(Some(client)),
        connects: Mutex::new(Vec::new()),
    });
    let dns = HttpTestDns {
        queries: Mutex::new(Vec::new()),
    };
    let server_task = tokio::spawn(async move {
        let mut request = Vec::new();
        loop {
            let mut chunk = [0; 1024];
            let len = server.read(&mut chunk).await.unwrap();
            assert_ne!(len, 0, "HTTP request ended before its headers");
            request.extend_from_slice(&chunk[..len]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        let request = String::from_utf8(request).unwrap().to_ascii_lowercase();
        assert!(request.starts_with("get /lookup?kind=peer http/1.1\r\n"));
        assert!(request.contains("host: discovery.example:18080\r\n"));
        assert!(request.contains("user-agent: easytier/test\r\n"));
        assert!(request.contains("x-network-name: test-network\r\n"));
        assert!(request.contains("connection: close\r\n"));

        server
                .write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: tcp://192.0.2.10:11010\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
                )
                .await
                .unwrap();
        server.shutdown().await.unwrap();
    });

    let dns = Arc::new(dns);
    let resolver = CoreManualEndpointResolver::new(
        host.clone(),
        dns.clone(),
        Arc::new(TestResolver::default()),
        ManualEndpointDiscoveryConfig {
            user_agent: "easytier/test".into(),
            network_name: "test-network".into(),
            http_timeout: Duration::from_secs(1),
            http_ip_version: IpVersion::V4,
            http_tcp_bind: TcpBindOptions::default().with_socket_mark(Some(9)),
            ..Default::default()
        },
    );
    let endpoint = resolver
        .resolve_endpoint(
            &"http://discovery.example:18080/lookup?kind=peer"
                .parse()
                .unwrap(),
        )
        .await
        .unwrap();
    crate::foundation::time::timeout(Duration::from_secs(1), server_task)
        .await
        .expect("HTTP fetch test server did not finish")
        .unwrap();

    assert_eq!(endpoint.as_str(), "tcp://192.0.2.10:11010");
    assert_eq!(
        *dns.queries.lock().unwrap(),
        [DnsQuery::new(
            "discovery.example",
            SocketContext {
                ip_version: IpVersion::V4,
                socket_mark: Some(9),
                netns: None,
            }
        )]
    );
    assert_eq!(host.connects.lock().unwrap().len(), 1);
    let options = &host.connects.lock().unwrap()[0];
    assert_eq!(options.remote_addr, "192.0.2.1:18080".parse().unwrap());
    assert_eq!(options.purpose, TcpSocketPurpose::ManualConnect);
    assert_eq!(options.bind.context.socket_mark, Some(9));
}

#[tokio::test]
async fn https_fetch_reaches_tls_handshake_without_global_provider() {
    // 同时启用 rustls/aws_lc_rs 时也应能发送 ClientHello，避免因特性合并而触发 panic（#2607）。
    let (client, mut server) = tokio::io::duplex(8192);
    let host = Arc::new(HttpTestHost {
        stream: Mutex::new(Some(client)),
        connects: Mutex::new(Vec::new()),
    });
    let dns = HttpTestDns {
        queries: Mutex::new(Vec::new()),
    };
    let server_task = tokio::spawn(async move {
        let mut record_header = [0; 5];
        server.read_exact(&mut record_header).await.unwrap();
        assert_eq!(record_header[0], 22, "expected a TLS handshake record");
        // 直接关闭连接，使发现过程报告握手失败，以验证加密提供者选择过程可正常执行。
    });

    let resolver = CoreManualEndpointResolver::new(
        host,
        Arc::new(dns),
        Arc::new(TestResolver::default()),
        ManualEndpointDiscoveryConfig {
            http_timeout: Duration::from_secs(5),
            http_ip_version: IpVersion::V4,
            ..Default::default()
        },
    );
    let error = resolver
        .resolve_endpoint(&"https://discovery.example/lookup".parse().unwrap())
        .await
        .expect_err("server closed during the TLS handshake");
    assert!(format!("{error:#}").contains("HTTPS handshake failed"));
    server_task.await.unwrap();
}

#[derive(Default)]
struct TestResolver {
    txt: String,
    srv: Vec<DnsSrvRecord>,
    queries: Mutex<Vec<DnsQuery>>,
}

#[async_trait]
impl DnsRecordResolver for TestResolver {
    async fn resolve_txt(&self, query: DnsQuery) -> anyhow::Result<String> {
        self.queries.lock().unwrap().push(query);
        Ok(self.txt.clone())
    }

    async fn resolve_srv(&self, query: DnsQuery) -> anyhow::Result<Vec<DnsSrvRecord>> {
        self.queries.lock().unwrap().push(query);
        Ok(self.srv.clone())
    }
}

#[tokio::test]
#[ignore = "release performance baseline"]
async fn bench_txt_resolver() {
    let records = Arc::new(TestResolver {
        txt: "invalid tcp://192.0.2.1:11010 udp://192.0.2.2:11010".into(),
        srv: Vec::new(),
        queries: Mutex::new(Vec::with_capacity(100_000)),
    });
    let resolver = CoreManualEndpointResolver::new(
        Arc::new(HttpTestHost {
            stream: Mutex::new(None),
            connects: Mutex::new(Vec::new()),
        }),
        Arc::new(HttpTestDns {
            queries: Mutex::new(Vec::new()),
        }),
        records.clone(),
        ManualEndpointDiscoveryConfig::default(),
    );
    let input = "txt://bootstrap.example".parse().unwrap();
    for sample in 0..10 {
        let start = std::time::Instant::now();
        for _ in 0..100_000 {
            std::hint::black_box(resolver.resolve_endpoint(&input).await.unwrap());
        }
        let elapsed = start.elapsed();
        records.queries.lock().unwrap().clear();
        if sample > 0 {
            println!("txt_resolver_ns {}", elapsed.as_nanos() / 100_000);
        }
    }
}

#[tokio::test]
async fn core_endpoint_resolver_owns_record_scheme_dispatch() {
    let host = Arc::new(HttpTestHost {
        stream: Mutex::new(None),
        connects: Mutex::new(Vec::new()),
    });
    let dns: Arc<dyn DnsResolver> = Arc::new(HttpTestDns {
        queries: Mutex::new(Vec::new()),
    });
    let records = Arc::new(TestResolver {
        txt: "tcp://192.0.2.10:11010".to_owned(),
        srv: vec![DnsSrvRecord {
            priority: 1,
            weight: 10,
            port: 11012,
            target: "peer.example.com.".to_owned(),
        }],
        queries: Mutex::new(Vec::new()),
    });
    let record_context = SocketContext {
        ip_version: IpVersion::V6,
        socket_mark: Some(17),
        netns: None,
    };
    let resolver = CoreManualEndpointResolver::new(
        host,
        dns,
        records.clone(),
        ManualEndpointDiscoveryConfig {
            user_agent: "easytier/test".to_owned(),
            network_name: "test-network".to_owned(),
            http_timeout: Duration::from_secs(1),
            http_ip_version: IpVersion::Both,
            http_tcp_bind: TcpBindOptions::default(),
            dns_record_context: record_context.clone(),
            srv_protocols: vec!["quic".to_owned()],
        },
    );

    let txt = resolver
        .resolve_endpoint(&"txt://discovery.example".parse().unwrap())
        .await
        .unwrap();
    let srv = resolver
        .resolve_endpoint(&"srv://discovery.example".parse().unwrap())
        .await
        .unwrap();

    assert_eq!(txt.as_str(), "tcp://192.0.2.10:11010");
    assert_eq!(srv.as_str(), "quic://peer.example.com.:11012");
    assert_eq!(
        *records.queries.lock().unwrap(),
        [
            DnsQuery::new("discovery.example", record_context.clone()),
            DnsQuery::new("_easytier._quic.discovery.example", record_context)
        ]
    );
}

#[tokio::test]
async fn core_endpoint_resolver_passes_http_config_and_error_classification() {
    let (client, mut server) = tokio::io::duplex(8192);
    let host = Arc::new(HttpTestHost {
        stream: Mutex::new(Some(client)),
        connects: Mutex::new(Vec::new()),
    });
    let dns = Arc::new(HttpTestDns {
        queries: Mutex::new(Vec::new()),
    });
    let records = Arc::new(TestResolver {
        txt: String::new(),
        srv: Vec::new(),
        queries: Mutex::new(Vec::new()),
    });
    let server_task = tokio::spawn(async move {
        let mut request = Vec::new();
        loop {
            let mut chunk = [0; 1024];
            let len = server.read(&mut chunk).await.unwrap();
            assert_ne!(len, 0, "HTTP request ended before its headers");
            request.extend_from_slice(&chunk[..len]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        let request = String::from_utf8(request).unwrap().to_ascii_lowercase();
        assert!(request.contains("user-agent: easytier/facade-test\r\n"));
        assert!(request.contains("x-network-name: facade-network\r\n"));
        server
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot a URL",
            )
            .await
            .unwrap();
        server.shutdown().await.unwrap();
    });
    let resolver = CoreManualEndpointResolver::new(
        host.clone(),
        dns.clone(),
        records,
        ManualEndpointDiscoveryConfig {
            user_agent: "easytier/facade-test".to_owned(),
            network_name: "facade-network".to_owned(),
            http_timeout: Duration::from_secs(1),
            http_ip_version: IpVersion::V4,
            http_tcp_bind: TcpBindOptions::default().with_socket_mark(Some(23)),
            dns_record_context: SocketContext::default(),
            srv_protocols: Vec::new(),
        },
    );

    let error = resolver
        .resolve_endpoint(&"http://discovery.example:18081/endpoint".parse().unwrap())
        .await
        .unwrap_err();
    crate::foundation::time::timeout(Duration::from_secs(1), server_task)
        .await
        .expect("HTTP facade test server did not finish")
        .unwrap();

    assert!(error.to_string().starts_with("Invalid Url:"));
    assert_eq!(
        *dns.queries.lock().unwrap(),
        [DnsQuery::new(
            "discovery.example",
            SocketContext {
                ip_version: IpVersion::V4,
                socket_mark: Some(23),
                netns: None,
            }
        )]
    );
    let connects = host.connects.lock().unwrap();
    assert_eq!(connects.len(), 1);
    assert_eq!(connects[0].remote_addr, "192.0.2.1:18081".parse().unwrap());
    assert_eq!(connects[0].bind.context.socket_mark, Some(23));
}

async fn serve_http_response(
    mut stream: DuplexStream,
    expected_host: &'static str,
    response: &'static str,
) {
    let mut request = Vec::new();
    loop {
        let mut chunk = [0; 1024];
        let len = stream.read(&mut chunk).await.unwrap();
        assert_ne!(len, 0, "HTTP request ended before its headers");
        request.extend_from_slice(&chunk[..len]);
        if request.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    let request = String::from_utf8(request).unwrap().to_ascii_lowercase();
    assert!(
        request.contains(&format!("host: {expected_host}\r\n")),
        "unexpected request host in {request:?}"
    );
    stream.write_all(response.as_bytes()).await.unwrap();
    stream.shutdown().await.unwrap();
}

#[tokio::test]
async fn resolver_follows_plain_http_redirects_across_real_requests() {
    // 第一个服务器以 308 重定向到普通 HTTP 地址，第二个以 200 返回连接地址列表。两跳均通过真实 HTTP，模拟 CDN 别名。
    let (first_client, first_server) = tokio::io::duplex(8192);
    let (second_client, second_server) = tokio::io::duplex(8192);
    let host = Arc::new(SequentialTestHost {
        streams: Mutex::new(VecDeque::from([first_client, second_client])),
        connects: Mutex::new(Vec::new()),
    });
    let dns: Arc<dyn DnsResolver> = Arc::new(HttpTestDns {
        queries: Mutex::new(Vec::new()),
    });
    let records = Arc::new(TestResolver {
        txt: String::new(),
        srv: Vec::new(),
        queries: Mutex::new(Vec::new()),
    });

    let first = tokio::spawn(serve_http_response(
        first_server,
        "first.example",
        "HTTP/1.1 308 Permanent Redirect\r\nLocation: http://second.example/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    ));
    let second = tokio::spawn(serve_http_response(
        second_server,
        "second.example",
        "HTTP/1.1 200 OK\r\nContent-Length: 21\r\nConnection: close\r\n\r\ntcp://127.0.0.1:25888",
    ));

    let resolver = CoreManualEndpointResolver::new(
        host.clone(),
        dns,
        records,
        ManualEndpointDiscoveryConfig {
            user_agent: "easytier/test".to_owned(),
            network_name: "redirect-network".to_owned(),
            http_timeout: Duration::from_secs(5),
            http_ip_version: IpVersion::Both,
            http_tcp_bind: TcpBindOptions::default(),
            dns_record_context: SocketContext::default(),
            srv_protocols: Vec::new(),
        },
    );

    let endpoint = resolve_manual_endpoint(&resolver, "http://first.example/".parse().unwrap())
        .await
        .unwrap();

    crate::foundation::time::timeout(Duration::from_secs(1), first)
        .await
        .expect("first HTTP test server did not finish")
        .unwrap();
    crate::foundation::time::timeout(Duration::from_secs(1), second)
        .await
        .expect("second HTTP test server did not finish")
        .unwrap();

    assert_eq!(endpoint.url.as_str(), "tcp://127.0.0.1:25888");
    assert_eq!(endpoint.tunnel_prefixes, ["http", "http"]);
    let connects = host.connects.lock().unwrap();
    assert_eq!(connects.len(), 2);
    assert_eq!(connects[1].remote_addr, "192.0.2.1:80".parse().unwrap());
}
