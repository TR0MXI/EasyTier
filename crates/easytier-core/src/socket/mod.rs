//! 核心使用的通信端点。宿主通过 [`crate::host`] 提供平台能力，协议升级器将已建立的端点转换为 [`crate::tunnel`] 中的隧道。

pub mod retry;
/// 进程内使用环形队列的套接字。
pub mod ring;
/// 可移植 TCP 套接字和绑定选项。
pub mod tcp;
/// UDP 套接字及会话复用。
pub mod udp;

/// 构造和反序列化采用相同默认值。宿主套接字默认绕过 VPN，本地及 TUN 端点显式关闭该选项。
pub(crate) const fn default_need_protect() -> bool {
    true
}

use std::{fmt::Debug, sync::Arc};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use url::Url;

/// 读取监听器当前连接数的接口。
pub trait ListenerConnectionCounter: Debug + Send + Sync {
    /// 返回当前连接数。
    fn get(&self) -> Option<u32>;
}

#[derive(Debug)]
pub(crate) struct EmptyConnectionCounter;

impl ListenerConnectionCounter for EmptyConnectionCounter {
    fn get(&self) -> Option<u32> {
        None
    }
}

/// 可由核心驱动的监听端点。
#[async_trait]
#[auto_impl::auto_impl(Box)]
pub trait SocketListener: Debug + Send {
    /// 接受连接后交付的对象类型。
    type Accepted: Send + 'static;

    /// 绑定或重新启动监听端点。
    async fn listen(&mut self) -> anyhow::Result<()>;

    /// 等待一个新的入站连接。
    async fn accept(&mut self) -> anyhow::Result<Self::Accepted>;

    /// 返回实际监听地址。
    fn local_url(&self) -> Url;

    /// 获取可选的连接计数器。
    fn connection_counter(&self) -> Arc<dyn ListenerConnectionCounter> {
        Arc::new(EmptyConnectionCounter)
    }
}

/// 拨号或绑定允许的 IP 地址族。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IpVersion {
    /// 仅使用 IPv4。
    V4,
    /// 仅使用 IPv6。
    V6,
    /// 允许 IPv4 和 IPv6。
    Both,
}

/// 用于宿主网络命名空间选择的标识。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetNamespace(String);

impl NetNamespace {
    /// 根据宿主提供的标识构造网络命名空间。
    pub fn new(token: impl Into<String>) -> Self {
        Self(token.into())
    }

    /// 返回宿主用于识别命名空间的值。
    pub fn token(&self) -> &str {
        &self.0
    }
}

/// 宿主创建套接字时使用的网络上下文。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketContext {
    /// 允许使用的 IP 版本。
    pub ip_version: IpVersion,
    /// 宿主设置的路由标记。
    pub socket_mark: Option<u32>,
    /// 套接字所属的网络命名空间。
    pub netns: Option<NetNamespace>,
}

impl SocketContext {
    /// 创建默认的套接字上下文。
    pub fn new() -> Self {
        Self::default()
    }

    /// 设置允许的 IP 地址族。
    pub fn with_ip_version(mut self, ip_version: IpVersion) -> Self {
        self.ip_version = ip_version;
        self
    }

    /// 设置套接字的路由标记。
    pub fn with_socket_mark(mut self, socket_mark: Option<u32>) -> Self {
        self.socket_mark = socket_mark;
        self
    }

    /// 指定目标网络命名空间。
    pub fn with_netns(mut self, netns: Option<NetNamespace>) -> Self {
        self.netns = netns;
        self
    }
}

impl Default for SocketContext {
    fn default() -> Self {
        Self {
            ip_version: IpVersion::Both,
            socket_mark: None,
            netns: None,
        }
    }
}
