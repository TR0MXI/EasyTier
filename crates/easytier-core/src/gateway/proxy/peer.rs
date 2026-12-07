//! 包代理在两个方向使用的节点能力。注册句柄的所有者决定过滤器的有效期。
use crate::{
    config::PeerId,
    packet::ZCPacket,
    peers::{PeerPacketFilter, error::Error},
};
use std::{future::Future, sync::Arc};

pub(crate) trait PeerFilterRegistry: Send + Sync + 'static {
    type Registration: Send + Sync;
    fn register_peer_filter(
        &self,
        filter: Arc<dyn PeerPacketFilter + Send + Sync>,
    ) -> Self::Registration;
}

pub(crate) trait DatagramPeer: PeerFilterRegistry {
    fn send_msg_for_proxy(
        &self,
        packet: ZCPacket,
        destination: PeerId,
    ) -> impl Future<Output = Result<(), Error>> + Send;
}
