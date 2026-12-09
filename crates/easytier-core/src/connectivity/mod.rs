//! 组网实例的端点发现、拨号与协议升级。

use std::{
    fmt::Debug,
    net::{Ipv6Addr, SocketAddr},
};

use url::Url;

pub mod composite;
/// 基于候选地址的节点直连。
pub mod direct;
/// NAT 打洞与网关端口映射。
pub mod hole_punch;
pub(crate) mod peer;
// 宿主驱动的适配器链用于 WASI。在原生目标也保留公开入口，以反映该接口在 WASI 构建中的用途。
pub mod connector_host;
/// 手动端点的拨号和重连。
pub mod manual;
/// 将已连接的传输升级为隧道。
pub mod protocol;
/// STUN 地址探测与 NAT 信息收集。
pub mod stun;
/// 建立协议升级所需的底层传输。
pub mod transport;

/// 查询实例当前运行的监听地址。监听层的注册表实现此接口，连接器据此避开会回到本实例的拨号地址。
pub trait LocalListenerUrls: Debug + Send + Sync + 'static {
    /// 列出实例当前已启动的监听地址。
    fn local_listener_urls(&self) -> Vec<Url>;
}

/// 返回空监听列表的 [`LocalListenerUrls`] 实现。
#[derive(Debug, Default)]
pub struct NoLocalListeners;

impl LocalListenerUrls for NoLocalListeners {
    fn local_listener_urls(&self) -> Vec<Url> {
        Vec::new()
    }
}

mod resolve;
pub(crate) use resolve::resolve_url_addrs;

pub(crate) fn is_public_unicast_ipv6(ip: Ipv6Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_unicast_link_local()
        && !ip.is_unique_local()
}

pub(crate) fn socket_url(scheme: &str, addr: SocketAddr) -> Url {
    let mut url =
        Url::parse(&format!("{scheme}://0.0.0.0")).expect("static transport URL should be valid");
    url.set_ip_host(addr.ip())
        .expect("socket IP should be a valid URL host");
    url.set_port(Some(addr.port()))
        .expect("transport URL should accept a port");
    url
}
