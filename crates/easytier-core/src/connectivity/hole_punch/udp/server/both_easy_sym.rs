use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};

use anyhow::Context;
use tokio::sync::Mutex;
use tokio_util::task::AbortOnDropHandle;

use crate::{
    foundation::time::Instant,
    packet::{HOLE_PUNCH_PACKET_BODY_LEN, new_hole_punch_packet},
    proto::peer_rpc::{SendPunchPacketBothEasySymRequest, SendPunchPacketBothEasySymResponse},
    socket::udp::VirtualUdpSocket,
};

use super::{
    super::{
        UdpHolePunchRuntime, UdpHolePunchTransportSink, UdpPunchListener, UdpResolvedPublicAddr,
        UdpSocketArray,
    },
    common::{UdpHolePunchServerCommon, drain_retiring_listeners},
};

pub struct UdpBothEasySymPunchServer<R, T>
where
    R: UdpHolePunchRuntime,
    T: UdpHolePunchTransportSink + 'static,
{
    pub(super) common: Arc<UdpHolePunchServerCommon<R, T>>,
    task: Mutex<Option<AbortOnDropHandle<()>>>,
}

impl<R, T> UdpBothEasySymPunchServer<R, T>
where
    R: UdpHolePunchRuntime,
    T: UdpHolePunchTransportSink + 'static,
{
    pub fn new(common: Arc<UdpHolePunchServerCommon<R, T>>) -> Self {
        Self {
            common,
            task: Mutex::new(None),
        }
    }

    pub async fn stop(&self) {
        let mut task = self.task.lock().await;
        if let Some(task) = task.as_mut() {
            task.abort();
            let _ = task.await;
        }
        task.take();
    }

    #[tracing::instrument(skip(self), ret, err)]
    pub async fn send_punch_packet_both_easy_sym(
        &self,
        public_ip: Ipv4Addr,
        request: SendPunchPacketBothEasySymRequest,
    ) -> anyhow::Result<SendPunchPacketBothEasySymResponse> {
        tracing::info!("send_punch_packet_both_easy_sym start");
        let busy_resp = Ok(SendPunchPacketBothEasySymResponse {
            is_busy: true,
            base_mapped_addr: None,
        });
        let Ok(mut locked_task) = self.task.try_lock() else {
            return busy_resp;
        };
        if locked_task.as_ref().is_some_and(|task| !task.is_finished()) {
            return busy_resp;
        }

        let dst_port = u16::try_from(request.dst_port_num)
            .ok()
            .filter(|&port| port > 0)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "send_punch_packet_both_easy_sym invalid dst port: {}",
                    request.dst_port_num
                )
            })?;

        let cur_mapped_addr = self
            .common
            .stun
            .get_udp_port_mapping(0)
            .await
            .with_context(|| "failed to get udp port mapping")?;

        const MAX_BOTH_EASY_SYM_SOCKETS: usize = 64;
        let socket_count = (request.udp_socket_count as usize).clamp(1, MAX_BOTH_EASY_SYM_SOCKETS);
        let transaction_id = request.transaction_id;

        let udp_array = UdpSocketArray::new_with_context(
            socket_count,
            self.common.runtime.clone(),
            self.common.runtime.socket_context(),
        );
        udp_array.add_interest_tid(transaction_id);
        udp_array.start().await?;

        let punch_packet =
            new_hole_punch_packet(transaction_id, HOLE_PUNCH_PACKET_BODY_LEN).into_bytes();
        let common = self.common.clone();

        let task = tokio::spawn(async move {
            let mut listeners = Vec::new();
            let start_time = Instant::now();
            let wait_time_ms = request.wait_time_ms.min(8000);
            'wait: while start_time.elapsed() < Duration::from_millis(wait_time_ms as u64) {
                if let Err(e) = udp_array
                    .send_with_all(
                        &punch_packet,
                        SocketAddr::V4(SocketAddrV4::new(public_ip, dst_port)),
                    )
                    .await
                {
                    tracing::error!(?e, "failed to send hole punch packet");
                    break;
                }

                let mut next_hit = udp_array
                    .wait_for_hit_or_sleep(transaction_id, Duration::from_millis(100))
                    .await;

                while let Some(hit) = next_hit {
                    tracing::info!(?hit, ?transaction_id, "got punched socket in both easy sym");
                    let remote_addr = hit.remote_addr;
                    let local_addr = match hit.socket.local_addr() {
                        Ok(addr) => addr,
                        Err(error) => {
                            tracing::warn!(?error, "failed to get punched socket address");
                            next_hit = udp_array.try_fetch_punched_socket(transaction_id);
                            continue;
                        }
                    };
                    let listener = match UdpPunchListener::from_socket(
                        hit.socket,
                        common.runtime.clone(),
                        UdpResolvedPublicAddr {
                            mapped_addr: SocketAddr::from((
                                Ipv4Addr::UNSPECIFIED,
                                local_addr.port(),
                            )),
                            port_mapping_lease: None,
                        },
                    ) {
                        Ok(listener) => listener,
                        Err(error) => {
                            tracing::warn!(?local_addr, %error, "discarding punched UDP socket");
                            next_hit = udp_array.try_fetch_punched_socket(transaction_id);
                            continue;
                        }
                    };
                    let record = common.track_pending_listener(listener).await;
                    listeners.push((record, remote_addr));
                    next_hit = udp_array.try_fetch_punched_socket(transaction_id);
                }

                if !listeners.is_empty() {
                    tracing::debug!(
                        punched_count = listeners.len(),
                        "got punched socket and keep sending punch packet"
                    );
                }

                for (listener, remote_addr) in &listeners {
                    let send_remote_ret =
                        listener.socket.send_to(&punch_packet, *remote_addr).await;
                    tracing::debug!(
                        ?send_remote_ret,
                        ?remote_addr,
                        "send hole punch packet to punched remote"
                    );
                }

                for (listener, _) in &listeners {
                    if listener.conn_count() > 0 {
                        tracing::info!(?listener.mapped_addr, "got punched listener");
                        break 'wait;
                    }
                }
            }

            for (listener, _) in listeners {
                if listener.conn_count() > 0 {
                    common.promote_pending_listener(listener).await;
                } else {
                    common.retire_pending_listener(listener).await;
                }
            }
            drain_retiring_listeners(common.retiring.as_ref()).await;
        });

        *locked_task = Some(AbortOnDropHandle::new(task));
        Ok(SendPunchPacketBothEasySymResponse {
            is_busy: false,
            base_mapped_addr: Some(cur_mapped_addr.into()),
        })
    }
}
