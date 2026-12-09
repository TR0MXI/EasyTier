use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};

use anyhow::Context;
use rand::RngExt;

use crate::{
    packet::{HOLE_PUNCH_PACKET_BODY_LEN, new_hole_punch_packet},
    proto::peer_rpc::{
        SendPunchPacketEasySymRequest, SendPunchPacketHardSymRequest,
        SendPunchPacketHardSymResponse,
    },
    socket::udp::VirtualUdpSocket,
};

use super::{
    super::{UdpHolePunchRuntime, UdpHolePunchTransportSink},
    MAX_K1_FOR_RANDOM_HARD_SYM, UdpHolePunchServer,
};

const MAX_SYM_PUBLIC_IPS: usize = 8;

impl<R, T> UdpHolePunchServer<R, T>
where
    R: UdpHolePunchRuntime,
    T: UdpHolePunchTransportSink + 'static,
{
    pub(super) async fn send_punch_packet_easy_sym_inner(
        &self,
        listener_mapped_addr: SocketAddr,
        request: SendPunchPacketEasySymRequest,
    ) -> anyhow::Result<()> {
        tracing::info!("send_punch_packet_easy_sym start");

        let listener = self
            .common
            .find_listener(&listener_mapped_addr)
            .await
            .ok_or(anyhow::anyhow!(
                "send_punch_packet_easy_sym failed to find listener"
            ))?;

        let public_ips: Vec<Ipv4Addr> = request
            .public_ips
            .into_iter()
            .take(MAX_SYM_PUBLIC_IPS)
            .map(Ipv4Addr::from)
            .collect();
        if public_ips.is_empty() {
            tracing::warn!("send_punch_packet_easy_sym got zero len public ip");
            anyhow::bail!("send_punch_packet_easy_sym got zero len public ip");
        }

        const MAX_EASY_SYM_PORT_COUNT: u32 = 256;

        let base_port_num = request.base_port_num;
        anyhow::ensure!(
            (1..=u16::MAX as u32).contains(&base_port_num),
            "send_punch_packet_easy_sym invalid base port"
        );
        let max_port_num = request.max_port_num.clamp(1, MAX_EASY_SYM_PORT_COUNT);
        let port_start = if request.is_incremental {
            base_port_num.saturating_add(1)
        } else {
            base_port_num.saturating_sub(max_port_num).max(1)
        };
        let port_end = if request.is_incremental {
            base_port_num
                .saturating_add(max_port_num)
                .min(u16::MAX as u32)
        } else {
            base_port_num.saturating_sub(1)
        };

        if port_end < port_start {
            anyhow::bail!("send_punch_packet_easy_sym invalid port range");
        }

        let ports = (port_start..=port_end)
            .map(|port| port as u16)
            .collect::<Vec<_>>();
        tracing::debug!(
            ?ports,
            ?public_ips,
            "send_punch_packet_easy_sym send to ports"
        );

        for _ in 0..2 {
            send_symmetric_hole_punch_packet(
                &ports,
                listener.clone(),
                request.transaction_id,
                &public_ips,
                0,
                ports.len(),
            )
            .await
            .with_context(|| "failed to send symmetric hole punch packet")?;
        }

        Ok(())
    }

    pub(super) async fn send_punch_packet_hard_sym_inner(
        &self,
        listener_mapped_addr: SocketAddr,
        request: SendPunchPacketHardSymRequest,
    ) -> anyhow::Result<SendPunchPacketHardSymResponse> {
        tracing::info!("try_punch_symmetric start");

        let listener = self
            .common
            .find_listener(&listener_mapped_addr)
            .await
            .ok_or(anyhow::anyhow!(
                "send_punch_packet_for_cone failed to find listener"
            ))?;

        let public_ips: Vec<Ipv4Addr> = request
            .public_ips
            .into_iter()
            .take(MAX_SYM_PUBLIC_IPS)
            .map(Ipv4Addr::from)
            .collect();
        if public_ips.is_empty() {
            tracing::warn!("try_punch_symmetric got zero len public ip");
            anyhow::bail!("try_punch_symmetric got zero len public ip");
        }

        let last_port_index = request.port_index as usize;
        let round = request.round.max(1);
        let mut max_k2: u32 = rand::rng().random_range(600..800);
        if round > 2 {
            max_k2 = (max_k2 * 2 / round).max(MAX_K1_FOR_RANDOM_HARD_SYM);
        }

        let mut next_port_index = 0;
        for _ in 0..2 {
            next_port_index = send_symmetric_hole_punch_packet(
                &self.shuffled_port_vec,
                listener.clone(),
                request.transaction_id,
                &public_ips,
                last_port_index,
                max_k2 as usize,
            )
            .await
            .with_context(|| "failed to send symmetric hole punch packet randomly")?;
        }

        Ok(SendPunchPacketHardSymResponse {
            next_port_index: next_port_index as u32,
        })
    }
}

#[tracing::instrument(err, ret(level = tracing::Level::DEBUG), skip(ports, udp))]
pub async fn send_symmetric_hole_punch_packet<S>(
    ports: &[u16],
    udp: Arc<S>,
    transaction_id: u32,
    public_ips: &[Ipv4Addr],
    port_start_idx: usize,
    max_packets: usize,
) -> anyhow::Result<usize>
where
    S: VirtualUdpSocket + 'static,
{
    tracing::debug!("sending hard symmetric hole punching packet");
    if ports.is_empty() || public_ips.is_empty() {
        return Ok(0);
    }
    let punch_packet =
        new_hole_punch_packet(transaction_id, HOLE_PUNCH_PACKET_BODY_LEN).into_bytes();
    const SYMMETRIC_PACING_BATCH_PORTS: usize = 10;
    const SYMMETRIC_PACING_SLEEP: Duration = Duration::from_millis(10);

    let mut sent_packets = 0;
    let mut cur_port_idx = port_start_idx;
    let mut ports_in_batch = 0usize;
    while sent_packets < max_packets {
        let port = ports[cur_port_idx % ports.len()];
        for pub_ip in public_ips {
            let addr = SocketAddr::V4(SocketAddrV4::new(*pub_ip, port));
            for _ in 0..3 {
                udp.send_to(&punch_packet, addr).await?;
            }
            sent_packets += 1;
        }
        cur_port_idx = cur_port_idx.wrapping_add(1);
        ports_in_batch += 1;
        if ports_in_batch >= SYMMETRIC_PACING_BATCH_PORTS && sent_packets < max_packets {
            ports_in_batch = 0;
            crate::foundation::time::sleep(SYMMETRIC_PACING_SLEEP).await;
        }
    }
    Ok(cur_port_idx % ports.len())
}
