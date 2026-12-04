use anyhow::Context as _;
use bytes::Bytes;
use http_body_util::{BodyExt as _, Empty};
use hyper::{Request, header};
use hyper_util::rt::TokioIo;
use rand::seq::{IteratorRandom, SliceRandom};
use rustls::pki_types::ServerName;
#[cfg(feature = "system-certificates")]
use rustls_platform_verifier::BuilderVerifierExt as _;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;
use tokio_util::task::AbortOnDropHandle;
use url::Url;

/// 已连接套接字上的单次 HTTP(S) 端点请求。
#[derive(Clone, Copy)]
pub struct HttpRequest<'a> {
    /// 用于请求目标、Host、TLS 校验及重定向解析的地址。
    pub url: &'a Url,
    /// 发送给发现服务的用户代理。
    pub user_agent: &'a str,
    /// 发送给发现服务的组网名称。
    pub network_name: &'a str,
}

/// 在调用者提供的字节流上完成单次 HTTP(S) 发现。嵌套端点由调用者按支持的传输协议校验。
pub async fn resolve_http<S>(
    socket: S,
    request: HttpRequest<'_>,
    accepts_nested: impl Fn(&Url) -> bool,
) -> anyhow::Result<Url>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let url = request.url;
    let response = match url.scheme() {
        "https" => {
            let server_name = tls_server_name(request.url)?;
            // Cargo 特性合并可能使宿主同时启用多个 rustls 后端。显式选择 ring，避免依赖进程提前安装提供者（#2607）。
            let tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .context("selecting HTTPS protocol versions failed")?;
            #[cfg(feature = "system-certificates")]
            let tls_config = tls_config
                .with_platform_verifier()
                .context("loading platform TLS verifier failed")?;
            #[cfg(not(feature = "system-certificates"))]
            let tls_config = tls_config.with_root_certificates(rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            });
            let tls_config = tls_config.with_no_client_auth();
            let stream = TlsConnector::from(Arc::new(tls_config))
                .connect(server_name, socket)
                .await
                .with_context(|| format!("HTTPS handshake failed for {}", request.url))?;
            send_http_discovery_request(stream, request).await
        }
        "http" => send_http_discovery_request(socket, request).await,
        scheme => anyhow::bail!("unsupported HTTP discovery scheme: {scheme}"),
    }?;
    resolve_http_endpoint(response, url, accepts_nested)
        .map(|endpoint| endpoint.url)
        .map_err(|error| anyhow::anyhow!("Invalid Url: {error}"))
}
fn tls_server_name(url: &Url) -> anyhow::Result<ServerName<'static>> {
    match url.host() {
        Some(url::Host::Domain(host)) => ServerName::try_from(host.to_owned())
            .with_context(|| format!("invalid HTTPS server name in {url}")),
        Some(url::Host::Ipv4(ip)) => Ok(ServerName::IpAddress(ip.into())),
        Some(url::Host::Ipv6(ip)) => Ok(ServerName::IpAddress(ip.into())),
        None => anyhow::bail!("HTTP discovery URL has no host: {url}"),
    }
}

async fn send_http_discovery_request<S>(
    stream: S,
    request: HttpRequest<'_>,
) -> anyhow::Result<HttpDiscoveryResponse>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let (mut sender, connection) = hyper::client::conn::http1::handshake(io)
        .await
        .with_context(|| format!("starting HTTP connection failed for {}", request.url))?;
    let connection_task = AbortOnDropHandle::new(tokio::spawn(connection));

    let request_target = &request.url[url::Position::BeforePath..url::Position::AfterQuery];
    let host_header = &request.url[url::Position::BeforeHost..url::Position::AfterPort];
    let outgoing = Request::builder()
        .method("GET")
        .uri(request_target)
        .header(header::HOST, host_header)
        .header(header::USER_AGENT, request.user_agent)
        .header("X-Network-Name", request.network_name)
        .header(header::CONNECTION, "close")
        .body(Empty::<Bytes>::new())?;
    let response = sender
        .send_request(outgoing)
        .await
        .with_context(|| format!("sending HTTP request failed for {}", request.url))?;
    let status_code = response.status().as_u16();
    let location = response
        .headers()
        .get(header::LOCATION)
        .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned());
    let body = response
        .into_body()
        .collect()
        .await
        .with_context(|| format!("reading HTTP response failed for {}", request.url))?
        .to_bytes();
    drop(sender);
    connection_task
        .await
        .context("HTTP connection task failed")?
        .with_context(|| format!("HTTP connection failed for {}", request.url))?;

    Ok(HttpDiscoveryResponse {
        status_code,
        location,
        body,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpEndpointSource {
    RedirectQuery,
    RedirectUrl,
    RedirectFollow,
    ResponseBody,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HttpDiscoveryResponse {
    pub status_code: u16,
    pub location: Option<String>,
    pub body: Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedHttpEndpoint {
    pub url: Url,
    pub source: HttpEndpointSource,
}

// 在原始字符串上检查显式的 scheme://。例如 ws:8443/next 可被归一化为 ws://0.0.32.251/next，
// 若只检查 Url::parse 的结果，会改变协议和目标地址。
fn has_explicit_scheme_prefix(url: &str) -> bool {
    let Some((scheme, _)) = url.split_once("://") else {
        return false;
    };
    let mut chars = scheme.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

fn resolve_http_redirect(
    location: &str,
    base: &Url,
    accepts_nested: impl Fn(&Url) -> bool,
) -> anyhow::Result<ResolvedHttpEndpoint> {
    // 以请求 URL 为基准解析 Location，使相对路径和省略协议的地址遵循浏览器语义，并保留绝对连接地址。
    let url = base
        .join(location)
        .with_context(|| format!("parsing redirect URL failed. url: {location}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Ok(ResolvedHttpEndpoint {
            url,
            source: HttpEndpointSource::RedirectUrl,
        });
    }

    let candidates = url
        .query_pairs()
        .filter_map(|(_, value)| Url::parse(&value).ok());
    if let Some(url) = candidates.choose(&mut rand::rng()) {
        return Ok(ResolvedHttpEndpoint {
            url,
            source: HttpEndpointSource::RedirectQuery,
        });
    }

    // 拼接形式为 http(s)://<连接地址>，须先确认原始后缀含有 scheme://。普通主机名即使带端口或恰与协议同名，也按重定向处理。
    if let Some(url) = location
        .strip_prefix(&format!("{}://", url.scheme()))
        .filter(|rest| has_explicit_scheme_prefix(rest))
        .and_then(|rest| Url::parse(rest).ok())
        .filter(accepts_nested)
    {
        return Ok(ResolvedHttpEndpoint {
            url,
            source: HttpEndpointSource::RedirectUrl,
        });
    }

    // 普通 HTTP(S) 重定向不携带嵌套的连接地址。将其交回 resolve_manual_endpoint，由该循环跟踪跳转、检测循环并限制跳数。
    tracing::debug!(%url, "http redirect location has no connector URL, following it");
    Ok(ResolvedHttpEndpoint {
        url,
        source: HttpEndpointSource::RedirectFollow,
    })
}

fn resolve_http_body(body: &str) -> anyhow::Result<ResolvedHttpEndpoint> {
    let mut candidates = body
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>();
    candidates.shuffle(&mut rand::rng());
    for candidate in candidates {
        if let Ok(url) = Url::parse(candidate) {
            return Ok(ResolvedHttpEndpoint {
                url,
                source: HttpEndpointSource::ResponseBody,
            });
        }
    }
    anyhow::bail!("no valid connector URL found in response body {body:?}")
}

fn resolve_http_endpoint(
    response: HttpDiscoveryResponse,
    base: &Url,
    accepts_nested: impl Fn(&Url) -> bool,
) -> anyhow::Result<ResolvedHttpEndpoint> {
    match response.status_code {
        300..=399 => resolve_http_redirect(
            response
                .location
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("HTTP redirect has no Location header"))?,
            base,
            accepts_nested,
        ),
        200..=299 => resolve_http_body(&String::from_utf8_lossy(&response.body)),
        status_code => anyhow::bail!(
            "unexpected HTTP discovery status {status_code}, body: {:?}",
            String::from_utf8_lossy(&response.body)
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn resolve(
        response: HttpDiscoveryResponse,
        base: &Url,
    ) -> anyhow::Result<ResolvedHttpEndpoint> {
        resolve_http_endpoint(response, base, |url| matches!(url.scheme(), "udp" | "tcp"))
    }
    #[test]
    fn discovers_an_endpoint_over_a_chunked_stream() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
            let (client, server) = tokio::io::duplex(512);
            let server = tokio::spawn(async move {
                let mut server = BufReader::new(server);
                let mut headers = String::new();
                while !headers.ends_with("\r\n\r\n") {
                    assert_ne!(server.read_line(&mut headers).await.unwrap(), 0);
                }
                let headers = headers.to_ascii_lowercase();
                assert!(headers.starts_with("get /peers?q=1 http/1.1\r\n"));
                for header in ["host: example.test:8080", "user-agent: test-agent", "x-network-name: overlay"] {
                    assert!(headers.lines().any(|line| line == header));
                }
                server.get_mut().write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\ntcp://\r\n7\r\nhost:42\r\n0\r\n\r\n").await.unwrap();
            });
            let url = "http://example.test:8080/peers?q=1".parse().unwrap();
            let endpoint = resolve_http(client, HttpRequest {
                url: &url, user_agent: "test-agent", network_name: "overlay",
            }, |_| false).await.unwrap();
            server.await.unwrap();
            assert_eq!(endpoint.as_str(), "tcp://host:42");
        });
    }

    #[test]
    fn http_discovery_interprets_redirect_and_body_forms() {
        let base: Url = "https://discovery.example/".parse().unwrap();
        let query = resolve(
            HttpDiscoveryResponse {
                status_code: 302,
                location: Some("https://redirect.example/?url=tcp://127.0.0.1:11010".to_owned()),
                body: Bytes::new(),
            },
            &base,
        )
        .unwrap();
        assert_eq!(query.url.as_str(), "tcp://127.0.0.1:11010");
        assert_eq!(query.source, HttpEndpointSource::RedirectQuery);

        let nested = resolve(
            HttpDiscoveryResponse {
                status_code: 302,
                location: Some("https://udp://127.0.0.1:11010".to_owned()),
                body: Bytes::new(),
            },
            &base,
        )
        .unwrap();
        assert_eq!(nested.url.as_str(), "udp://127.0.0.1:11010");
        assert_eq!(nested.source, HttpEndpointSource::RedirectUrl);

        let direct = resolve(
            HttpDiscoveryResponse {
                status_code: 307,
                location: Some("quic://127.0.0.1:11012".to_owned()),
                body: Bytes::new(),
            },
            &base,
        )
        .unwrap();
        assert_eq!(direct.url.as_str(), "quic://127.0.0.1:11012");
        assert_eq!(direct.source, HttpEndpointSource::RedirectUrl);

        let body = resolve(
            HttpDiscoveryResponse {
                status_code: 200,
                location: None,
                body: Bytes::from_static(b"invalid\nwg://127.0.0.1:11011\n"),
            },
            &base,
        )
        .unwrap();
        assert_eq!(body.url.as_str(), "wg://127.0.0.1:11011");
        assert_eq!(body.source, HttpEndpointSource::ResponseBody);
    }

    #[test]
    fn http_discovery_reports_malformed_redirect_location() {
        // 含空格的文本可能是合法的相对引用，可按基准 URL 解析。此处仅拒绝无法解析的地址。
        let error = resolve(
            HttpDiscoveryResponse {
                status_code: 302,
                location: Some("https://[".to_owned()),
                body: Bytes::new(),
            },
            &"https://discovery.example/".parse().unwrap(),
        )
        .unwrap_err();

        let message = error.to_string();
        assert!(message.contains("parsing redirect URL failed"));
        assert!(message.contains("https://["));
    }

    #[test]
    fn http_discovery_follows_plain_http_redirect_location() {
        let base: Url = "https://discovery.example/".parse().unwrap();
        for status_code in [301u16, 302, 303, 307, 308] {
            let endpoint = resolve(
                HttpDiscoveryResponse {
                    status_code,
                    location: Some("https://alias.example/next".to_owned()),
                    body: Bytes::new(),
                },
                &base,
            )
            .unwrap();

            assert_eq!(endpoint.url.as_str(), "https://alias.example/next");
            assert_eq!(endpoint.source, HttpEndpointSource::RedirectFollow);
        }

        // 带显式端口的普通地址不属于拼接形式。去掉 https:// 后，URL 解析器可能把 alias.example 当作协议。
        let endpoint = resolve(
            HttpDiscoveryResponse {
                status_code: 308,
                location: Some("https://alias.example:8443/next".to_owned()),
                body: Bytes::new(),
            },
            &base,
        )
        .unwrap();

        assert_eq!(endpoint.url.as_str(), "https://alias.example:8443/next");
        assert_eq!(endpoint.source, HttpEndpointSource::RedirectFollow);
    }

    #[test]
    fn http_discovery_does_not_mistake_connector_named_hosts_for_connectors() {
        let base: Url = "https://discovery.example/".parse().unwrap();
        // 短主机名即使与连接协议同名也应视为普通重定向；先检查原始后缀，避免 ws:8443/next 被改写为另一地址。
        for location in [
            "https://tcp:8443/next",
            "https://txt:8443/next",
            "https://ws:8443/next",
            "https://wss:8443/next",
            "https://http:8443/next",
            "https://https:8443/next",
        ] {
            let endpoint = resolve(
                HttpDiscoveryResponse {
                    status_code: 302,
                    location: Some(location.to_owned()),
                    body: Bytes::new(),
                },
                &base,
            )
            .unwrap();
            assert_eq!(endpoint.url.as_str(), location);
            assert_eq!(endpoint.source, HttpEndpointSource::RedirectFollow);
        }

        // 后缀显式包含 scheme://host:port 时，优先按拼接的连接地址处理。
        let concatenated = resolve(
            HttpDiscoveryResponse {
                status_code: 302,
                location: Some("https://tcp://127.0.0.1:11010".to_owned()),
                body: Bytes::new(),
            },
            &base,
        )
        .unwrap();
        assert_eq!(concatenated.url.as_str(), "tcp://127.0.0.1:11010");
        assert_eq!(concatenated.source, HttpEndpointSource::RedirectUrl);
    }

    #[test]
    fn http_discovery_resolves_relative_redirect_locations() {
        let base: Url = "https://discovery.example/old".parse().unwrap();

        let path = resolve(
            HttpDiscoveryResponse {
                status_code: 302,
                location: Some("/next".to_owned()),
                body: Bytes::new(),
            },
            &base,
        )
        .unwrap();
        assert_eq!(path.url.as_str(), "https://discovery.example/next");
        assert_eq!(path.source, HttpEndpointSource::RedirectFollow);

        let network_path = resolve(
            HttpDiscoveryResponse {
                status_code: 302,
                location: Some("//other.example/x".to_owned()),
                body: Bytes::new(),
            },
            &base,
        )
        .unwrap();
        assert_eq!(network_path.url.as_str(), "https://other.example/x");
        assert_eq!(network_path.source, HttpEndpointSource::RedirectFollow);
    }

    #[test]
    fn https_server_name_accepts_ip_literals_without_url_brackets() {
        let ipv4: Url = "https://192.0.2.1/".parse().unwrap();
        let ipv6: Url = "https://[2001:db8::1]/".parse().unwrap();

        assert_eq!(
            tls_server_name(&ipv4).unwrap(),
            ServerName::IpAddress(Ipv4Addr::new(192, 0, 2, 1).into())
        );
        assert_eq!(
            tls_server_name(&ipv6).unwrap(),
            ServerName::IpAddress("2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().into())
        );
    }
}
