use std::{sync::Arc, time::Duration};

use crate::{
    packet::{HOLE_PUNCH_PACKET_BODY_LEN, new_hole_punch_packet},
    socket::udp::VirtualUdpSocket,
};

use super::super::SendPunchPacketCone;

pub async fn send_cone_hole_punch_packets<S>(
    udp: Arc<S>,
    request: &SendPunchPacketCone,
    mut observer: crate::socket::udp::UdpHolePunchObserver,
) -> anyhow::Result<()>
where
    S: VirtualUdpSocket + 'static,
{
    let dest_ip = request.dest_addr.ip();
    if dest_ip.is_unspecified() || dest_ip.is_multicast() {
        anyhow::bail!(
            "send_punch_packet_for_cone dest_ip is malformed: {:?}",
            request
        );
    }

    const MAX_CONE_PACKETS_PER_BATCH: u32 = 16;
    const MAX_CONE_BATCH_COUNT: u32 = 16;
    const MAX_CONE_INTERVAL_MS: u32 = 5_000;

    let udp = udp.as_ref();
    let packet_count_per_batch = request
        .packet_count_per_batch
        .min(MAX_CONE_PACKETS_PER_BATCH);
    let packet_batch_count = request.packet_batch_count.min(MAX_CONE_BATCH_COUNT);
    let packet_interval_ms = request.packet_interval_ms.min(MAX_CONE_INTERVAL_MS);
    let punch_packet =
        new_hole_punch_packet(request.transaction_id, HOLE_PUNCH_PACKET_BODY_LEN).into_bytes();
    let punch_bytes = punch_packet.as_ref();
    let send_batch = |dest_addr| async move {
        for _ in 0..packet_count_per_batch {
            if let Err(err) = udp.send_to(punch_bytes, dest_addr).await {
                tracing::error!(
                    ?err,
                    ?dest_addr,
                    "failed to send hole punch packet to dest addr"
                );
            }
        }
    };
    let mut observed_addr = observer.source_addr();
    for _ in 0..packet_batch_count {
        tracing::info!(?request, "sending hole punching packet");

        send_batch(request.dest_addr).await;
        if let Some(addr) = observed_addr.filter(|addr| *addr != request.dest_addr) {
            send_batch(addr).await;
        }
        let interval =
            crate::foundation::time::sleep(Duration::from_millis(packet_interval_ms as u64));
        tokio::pin!(interval);
        if observed_addr.is_none() {
            tokio::select! {
                _ = &mut interval => {}
                addr = observer.wait_for_source_addr() => {
                    let addr = addr?;
                    observed_addr = Some(addr);
                    if addr != request.dest_addr {
                        send_batch(addr).await;
                    }
                    interval.await;
                }
            }
        } else {
            interval.await;
        }
    }

    Ok(())
}
