//! 握手完成后对数据限速，并在控制处理、直达队列和通用队列之间分流。
use std::sync::Arc;

use futures::Stream;
use tokio::sync::broadcast;

use super::{
    DirectPeerData, MpscTunnelSender, PacketRecvChan, PacketType, PeerPacketIngress, TunnelError,
    ZCPacket, data_packet_payload_len, send_peer_packet_to_chan,
};
use crate::{
    foundation::token_bucket::ArcByteLimiter,
    peers::{context::PeerTraffic, send_to_queue},
    tunnel::{
        StreamItem,
        rx_stage::{self, RxSink, RxStage},
    },
};

pub(super) struct PacketDispatch {
    pub(super) direct_data: Option<DirectPeerData>,
    pub(super) general: PacketRecvChan,
    pub(super) ingress: PeerPacketIngress,
    pub(super) network_name: String,
    pub(super) traffic: Arc<PeerTraffic>,
    pub(super) control: broadcast::Sender<ZCPacket>,
    pub(super) sink: MpscTunnelSender,
}

// 下游已关闭或首部损坏会终止读循环；只有来自隧道的错误作为任务错误上报。
pub(super) enum End {
    Stop,
    Tunnel(TunnelError),
}

impl From<TunnelError> for End {
    fn from(error: TunnelError) -> Self {
        Self::Tunnel(error)
    }
}

impl RxSink<ZCPacket> for PacketDispatch {
    type Error = End;

    async fn consume(&mut self, mut packet: ZCPacket) -> Result<(), End> {
        let Some(header) = packet.peer_manager_header() else {
            tracing::error!(?packet, "cannot decode peer manager header");
            return Err(End::Stop);
        };
        let len = packet.buf_len() as u64;
        if header.packet_type == PacketType::Ping as u8 {
            self.traffic.record_control_rx(&self.network_name, len);
            packet.mut_peer_manager_header().unwrap().packet_type = PacketType::Pong as u8;
            if let Err(error) = self.sink.send(packet).await {
                tracing::error!(?error, "peer conn send req error");
            } else {
                self.traffic.record_control_tx(&self.network_name, len);
            }
        } else if header.packet_type == PacketType::Pong as u8 {
            self.traffic.record_control_rx(&self.network_name, len);
            if let Err(error) = self.control.send(packet) {
                tracing::error!(?error, "peer conn send ctrl resp error");
            }
        } else {
            match &self.direct_data {
                Some(data) if data.accepts(header, packet.batch_len()) => {
                    send_to_queue(&data.sender, packet)
                        .await
                        .map_err(|_| End::Stop)?;
                }
                _ => send_peer_packet_to_chan(&self.general, packet, self.ingress)
                    .await
                    .map_err(|_| End::Stop)?,
            }
        }
        Ok(())
    }
}

pub(super) async fn run(
    stream: impl Stream<Item = StreamItem> + Send,
    limiter: Option<ArcByteLimiter>,
    dispatch: PacketDispatch,
) -> Result<(), TunnelError> {
    let rate_limit = rx_stage::sync_filter_map(move |packet: ZCPacket| {
        if let Some(limiter) = &limiter
            && let Some(len) = data_packet_payload_len(&packet)
            && !limiter.try_consume(len)
        {
            return None;
        }
        Some(packet)
    });
    match rate_limit.finish_with(dispatch).run(stream).await {
        Ok(()) | Err(End::Stop) => Ok(()),
        Err(End::Tunnel(error)) => {
            tracing::error!(?error, "peer conn recv error");
            Err(error)
        }
    }
}
