mod layer;
mod listener;
mod packet;
mod session;
mod virtual_socket;

#[cfg(test)]
mod tests;

const UDP_SESSION_RESEND_INTERVAL: std::time::Duration = std::time::Duration::from_millis(200);
const UDP_SESSION_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
const UDP_SESSION_QUEUE_CAPACITY: usize = 128;
const UDP_SESSION_RX_QUEUE_CAPACITY: usize = 512;
const UDP_SESSION_RX_RESERVED_CAPACITY: usize = 16;
const UDP_SESSION_TX_QUEUE_CAPACITY: usize = 128;

pub use layer::{UdpSessionDialer, UdpSessionLayer, UdpSessionSetupError};
pub use listener::{UdpSessionAcceptKind, UdpSessionSocketListener, accept_udp_session};
pub use packet::{
    UdpSessionPacketError, extract_dst_addr_from_v4_hole_punch_packet,
    extract_v6_hole_punch_packet, is_stun_packet, new_sack_packet, new_syn_packet,
    new_v4_hole_punch_packet, new_v6_hole_punch_packet, parse_quic_initial_dcid,
    parse_udp_session_datagram,
};
pub use session::{
    UdpHolePunchObserver, UdpHolePunchObserverRegistry, UdpSession, UdpSessionConnectError,
    UdpSessionConnectRequest, UdpSessionConnector, UdpSessionDirectIo, UdpSessionKind,
    UdpSessionLayerControl, UdpSessionListenRequest, UdpSessionListener, UdpSessionProtocol,
    UdpSessionSendBurst, UdpSessionSendPoller, UdpSessionSocket,
};
pub(crate) use session::{
    UdpSessionCleanup, UdpSessionCodec, UdpSessionDatagram, UdpSessionOutbound,
    UdpSessionTunnelParts,
};
pub use virtual_socket::{
    MAX_UDP_DATAGRAM_SIZE, MAX_UDP_SESSION_DATAGRAM_SIZE, NoopUdpSessionStunResponder,
    PreferredIpv6Source, UdpBindOptions, UdpSessionStunResponder, UdpSocketDatagram,
    UdpSocketPurpose, UdpSocketRecvMeta, UdpSocketSendMeta, VirtualUdpSocket,
    VirtualUdpSocketFactory, send_v4_hole_punch_control_packet, send_v6_hole_punch_control_packet,
};

/// UDP 会话的分流方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpSessionMode {
    /// 使用 EasyTier 的 UDP 复用协议。
    EasyTierMux,
    /// 按数据报特征识别上层协议。
    Classified(UdpSessionProtocol),
}
