use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

use crate::foundation::time::Instant;
use guarden::defer;
use rand::RngExt;
use tokio::sync::RwLock;
use tokio_util::task::AbortOnDropHandle;

use crate::{
    config::PeerId,
    connectivity::stun::StunInfoProvider,
    packet::{HOLE_PUNCH_PACKET_BODY_LEN, new_hole_punch_packet},
    proto::{
        peer_rpc::{
            SelectPunchListenerRequest, SendPunchPacketBothEasySymRequest,
            SendPunchPacketConeRequest, SendPunchPacketEasySymRequest,
            SendPunchPacketHardSymRequest,
        },
        rpc_types::{self, controller::BaseController},
    },
    socket::udp::{UdpBindOptions, UdpSessionSetupError, VirtualUdpSocket},
};

use super::{
    UdpHolePunchRpcSource, UdpHolePunchRuntime, UdpNatType, UdpPunchSocket, UdpSocketArray,
};

#[derive(Debug, thiserror::Error)]
pub enum UdpHolePunchClientError {
    #[error(transparent)]
    Rpc(#[from] rpc_types::error::Error),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

pub type UdpHolePunchClientResult<T> = Result<T, UdpHolePunchClientError>;

const PUNCH_RPC_TIMEOUT_MS: i32 = 4000;
const UDP_ARRAY_SIZE_FOR_HARD_SYM: usize = 84;
const UDP_ARRAY_SIZE_FOR_EASY_SYM_PREDICTABLE: usize = 24;
const UDP_ARRAY_SIZE_FOR_BOTH_EASY_SYM: usize = 25;
const EASY_SYM_PREDICTABLE_MAX_PORT_NUM: u32 = 100;
const BOTH_EASY_SYM_CANDIDATE_CONNECT_TIMEOUT: std::time::Duration =
    std::time::Duration::from_millis(1500);
const DST_PORT_OFFSET: u16 = 20;
const REMOTE_WAIT_TIME_MS: u64 = 5000;

fn punch_rpc_controller() -> BaseController {
    BaseController {
        timeout_ms: PUNCH_RPC_TIMEOUT_MS,
        ..Default::default()
    }
}

async fn select_remote_punch_listener<S: UdpHolePunchRpcSource>(
    rpc_source: &S,
    dst_peer_id: PeerId,
    transaction_id: Option<u32>,
) -> UdpHolePunchClientResult<(SocketAddr, Option<u32>)> {
    let resp = rpc_source
        .rpc_stub(dst_peer_id)
        .select_punch_listener(
            BaseController::default(),
            SelectPunchListenerRequest {
                force_new: false,
                prefer_port_mapping: true,
                transaction_id,
            },
        )
        .await?;
    let listener_mapped_addr = SocketAddr::from(
        resp.listener_mapped_addr
            .ok_or_else(|| anyhow::anyhow!("missing listener_mapped_addr"))?,
    );
    if let Some(expected_tid) = transaction_id
        && resp
            .transaction_id
            .is_some_and(|registered| registered != expected_tid)
    {
        return Err(
            anyhow::anyhow!("listener registered a different hole-punch transaction").into(),
        );
    }
    Ok((listener_mapped_addr, resp.transaction_id))
}

pub fn apply_peer_easy_sym_port_offset(base_port: u16, peer_is_incremental: bool) -> u16 {
    if peer_is_incremental {
        base_port.saturating_add(DST_PORT_OFFSET)
    } else {
        base_port.saturating_sub(DST_PORT_OFFSET).max(1)
    }
}

#[tracing::instrument(skip(runtime, rpc_source), fields(dst_peer_id), err)]
pub async fn punch_cone_to_cone<R, S>(
    runtime: Arc<R>,
    rpc_source: Arc<S>,
    dst_peer_id: PeerId,
) -> UdpHolePunchClientResult<Option<UdpPunchSocket>>
where
    R: UdpHolePunchRuntime,
    S: UdpHolePunchRpcSource,
{
    tracing::info!(?dst_peer_id, "start hole punching");
    let tid = rand::random();

    let select_fut = select_remote_punch_listener(rpc_source.as_ref(), dst_peer_id, Some(tid));

    let local_fut = async {
        let local_socket = UdpHolePunchRuntime::bind_udp(
            runtime.as_ref(),
            UdpBindOptions::hole_punch_control().with_context(
                runtime
                    .socket_context()
                    .with_ip_version(crate::socket::IpVersion::V4),
            ),
        )
        .await?;
        let resolved = runtime
            .resolve_udp_public_addr_without_port_mapping(local_socket.clone())
            .await?;
        Ok::<_, UdpHolePunchClientError>((local_socket, resolved))
    };

    let ((remote_mapped_addr, registered_tid), (local_socket, resolved)) =
        tokio::try_join!(select_fut, local_fut)?;
    tracing::debug!(
        source_observation_registered = registered_tid == Some(tid),
        "selected hole-punch listener"
    );
    let local_mapped_addr = resolved.mapped_addr;
    let _local_port_mapping_lease = resolved.port_mapping_lease;

    tracing::debug!(
        ?local_mapped_addr,
        ?remote_mapped_addr,
        "hole punch got remote listener"
    );

    let punch_packet = new_hole_punch_packet(tid, HOLE_PUNCH_PACKET_BODY_LEN).into_bytes();

    send_from_local(local_socket.as_ref(), &punch_packet, remote_mapped_addr).await?;

    let rpc_source_for_task = rpc_source.clone();
    let _punch_task = AbortOnDropHandle::new(tokio::spawn(async move {
        if let Err(e) = rpc_source_for_task
            .rpc_stub(dst_peer_id)
            .send_punch_packet_cone(
                punch_rpc_controller(),
                SendPunchPacketConeRequest {
                    listener_mapped_addr: Some(remote_mapped_addr.into()),
                    dest_addr: Some(local_mapped_addr.into()),
                    transaction_id: tid,
                    packet_count_per_batch: 2,
                    packet_batch_count: 5,
                    packet_interval_ms: 400,
                },
            )
            .await
        {
            tracing::error!(?e, "failed to call remote send punch packet");
        }
    }));

    // 连接期间由会话层收包。即使实际源地址与 STUN 候选不同，监听器仍可直接回复 SYN 的来源。
    connect_with_punch_probes(
        runtime.as_ref(),
        local_socket,
        remote_mapped_addr,
        &punch_packet,
        false,
    )
    .await
}

async fn connect_with_punch_probes<R>(
    runtime: &R,
    local_socket: Arc<R::Socket>,
    remote_mapped_addr: SocketAddr,
    punch_packet: &[u8],
    send_before_attempt: bool,
) -> UdpHolePunchClientResult<Option<UdpPunchSocket>>
where
    R: UdpHolePunchRuntime,
{
    for _ in 0..2 {
        if send_before_attempt {
            // 对端可能仍在接收原始打洞包；在其切换为会话监听器之前继续探测。
            send_from_local(local_socket.as_ref(), punch_packet, remote_mapped_addr).await?;
        }
        let connect = runtime.connect_with_socket(local_socket.clone(), remote_mapped_addr);
        tokio::pin!(connect);
        loop {
            tokio::select! {
                result = &mut connect => {
                    match result {
                        Ok(socket) => return Ok(Some(socket)),
                        Err(e) if e.is::<UdpSessionSetupError>() => return Err(e.into()),
                        Err(e) => {
                            tracing::error!(?e, "failed to connect with socket");
                            break;
                        }
                    }
                }
                _ = crate::foundation::time::sleep(std::time::Duration::from_millis(200)) => {
                    send_from_local(local_socket.as_ref(), punch_packet, remote_mapped_addr).await?;
                }
            }
        }
    }
    Ok(None)
}

async fn send_from_local<S>(
    socket: &S,
    punch_packet: &[u8],
    remote_mapped_addr: SocketAddr,
) -> UdpHolePunchClientResult<()>
where
    S: VirtualUdpSocket,
{
    for _ in 0..3 {
        socket
            .send_to(punch_packet, remote_mapped_addr)
            .await
            .map_err(anyhow::Error::from)?;
    }
    Ok(())
}

pub struct UdpSymToConePunchClient<R, S>
where
    R: UdpHolePunchRuntime,
    S: UdpHolePunchRpcSource,
{
    runtime: Arc<R>,
    rpc_source: Arc<S>,
    stun: Arc<dyn StunInfoProvider>,
    udp_array: RwLock<Option<Arc<UdpSocketArray<R>>>>,
}

impl<R, S> UdpSymToConePunchClient<R, S>
where
    R: UdpHolePunchRuntime,
    S: UdpHolePunchRpcSource,
{
    pub fn new(runtime: Arc<R>, rpc_source: Arc<S>, stun: Arc<dyn StunInfoProvider>) -> Self {
        Self {
            runtime,
            rpc_source,
            stun,
            udp_array: RwLock::new(None),
        }
    }

    pub async fn clear_udp_array(&self) {
        let mut wlocked = self.udp_array.write().await;
        wlocked.take();
    }

    async fn prepare_udp_array(&self) -> anyhow::Result<Arc<UdpSocketArray<R>>> {
        let mut wlocked = self.udp_array.write().await;
        let udp_array = wlocked
            .get_or_insert_with(|| {
                Arc::new(UdpSocketArray::new_with_context(
                    UDP_ARRAY_SIZE_FOR_HARD_SYM,
                    self.runtime.clone(),
                    self.runtime.socket_context(),
                ))
            })
            .clone();
        // 握手成功的候选即使未通过传输接纳也会移出数组。只补充空位，保留其他候选的 NAT 映射。
        udp_array.start().await?;
        Ok(udp_array)
    }

    async fn get_base_port_for_easy_sym(&self, my_nat_info: UdpNatType) -> Option<u16> {
        if my_nat_info.get_inc_of_easy_sym().is_some() {
            match self.stun.get_udp_port_mapping(0).await {
                Ok(addr) => Some(addr.port()),
                ret => {
                    tracing::warn!(?ret, "failed to get udp port mapping for easy sym");
                    None
                }
            }
        } else {
            None
        }
    }

    async fn remote_send_hole_punch_packet_predictable(
        rpc_source: Arc<S>,
        dst_peer_id: PeerId,
        base_port_for_easy_sym: u16,
        my_nat_info: UdpNatType,
        remote_mapped_addr: SocketAddr,
        public_ips: Vec<Ipv4Addr>,
        tid: u32,
    ) {
        let Some(inc) = my_nat_info.get_inc_of_easy_sym() else {
            return;
        };
        let req = SendPunchPacketEasySymRequest {
            listener_mapped_addr: Some(remote_mapped_addr.into()),
            public_ips: public_ips.into_iter().map(Into::into).collect(),
            transaction_id: tid,
            base_port_num: base_port_for_easy_sym as u32,
            max_port_num: EASY_SYM_PREDICTABLE_MAX_PORT_NUM,
            is_incremental: inc,
        };
        tracing::debug!(?req, "send punch packet for easy sym start");
        let ret = rpc_source
            .rpc_stub(dst_peer_id)
            .send_punch_packet_easy_sym(punch_rpc_controller(), req)
            .await;
        tracing::debug!(?ret, "send punch packet for easy sym return");
    }

    async fn remote_send_hole_punch_packet_random(
        rpc_source: Arc<S>,
        dst_peer_id: PeerId,
        remote_mapped_addr: SocketAddr,
        public_ips: Vec<Ipv4Addr>,
        tid: u32,
        round: u32,
        port_index: u32,
    ) -> Option<u32> {
        let req = SendPunchPacketHardSymRequest {
            listener_mapped_addr: Some(remote_mapped_addr.into()),
            public_ips: public_ips.into_iter().map(Into::into).collect(),
            transaction_id: tid,
            round,
            port_index,
        };
        tracing::debug!(?req, "send punch packet for hard sym start");
        match rpc_source
            .rpc_stub(dst_peer_id)
            .send_punch_packet_hard_sym(punch_rpc_controller(), req)
            .await
        {
            Err(e) => {
                tracing::error!(?e, "failed to send punch packet for hard sym");
                None
            }
            Ok(resp) => Some(resp.next_port_index),
        }
    }

    async fn check_hole_punch_result<T>(
        &self,
        udp_array: &Arc<UdpSocketArray<R>>,
        packet: &[u8],
        tid: u32,
        remote_mapped_addr: SocketAddr,
        punch_task: &AbortOnDropHandle<T>,
    ) -> anyhow::Result<Option<UdpPunchSocket>> {
        let mut ret_socket = None;
        let mut finish_time: Option<Instant> = None;
        'wait: while finish_time.is_none_or(|t| t.elapsed().as_millis() < 1000) {
            udp_array.send_with_all(packet, remote_mapped_addr).await?;

            let mut next_socket = udp_array
                .wait_for_hit_or_sleep(tid, std::time::Duration::from_millis(200))
                .await;

            if finish_time.is_none() && punch_task.is_finished() {
                finish_time = Some(Instant::now());
            }

            if next_socket.is_none() {
                tracing::debug!("no punched socket found, wait for more time");
                continue;
            }

            while let Some(socket) = next_socket {
                match self
                    .runtime
                    .connect_with_socket(socket.socket.clone(), remote_mapped_addr)
                    .await
                {
                    Ok(socket) => {
                        ret_socket.replace(socket);
                        break 'wait;
                    }
                    Err(e) => {
                        tracing::error!(?e, "failed to connect with socket");
                        if !e.is::<UdpSessionSetupError>() {
                            udp_array.add_new_socket(socket.socket).await?;
                        }
                    }
                }
                next_socket = udp_array.try_fetch_punched_socket(tid);
            }
        }

        Ok(ret_socket)
    }

    #[tracing::instrument(err(level = tracing::Level::ERROR), skip(self))]
    pub async fn do_hole_punching(
        &self,
        dst_peer_id: PeerId,
        round: u32,
        last_port_idx: &mut usize,
        my_nat_info: UdpNatType,
    ) -> UdpHolePunchClientResult<Option<UdpPunchSocket>> {
        let (remote_mapped_addr, _) =
            select_remote_punch_listener(self.rpc_source.as_ref(), dst_peer_id, None).await?;

        if round.is_multiple_of(4) {
            let socket = self.runtime.bind_direct_connect_udp().await?;
            if let Ok(socket) = self
                .runtime
                .connect_with_socket(socket, remote_mapped_addr)
                .await
            {
                return Ok(Some(socket));
            }
        }

        let stun_info = self.stun.get_stun_info();
        let public_ips: Vec<Ipv4Addr> = stun_info
            .public_ip
            .iter()
            .filter_map(|x| x.parse().ok())
            .collect();
        if public_ips.is_empty() {
            return Err(anyhow::anyhow!("failed to get public ips").into());
        }

        let tid = rand::rng().random();
        let packet = new_hole_punch_packet(tid, HOLE_PUNCH_PACKET_BODY_LEN).into_bytes();

        let port_index = *last_port_idx as u32;
        if let Some(base_port) = self.get_base_port_for_easy_sym(my_nat_info).await {
            // 每次预测阶段在测得 base_port 后绑定全新小批套接字，避免多轮重试时旧 NAT 映射端口偏离预测窗口。
            let predictable_array = Arc::new(UdpSocketArray::new_with_context(
                UDP_ARRAY_SIZE_FOR_EASY_SYM_PREDICTABLE,
                self.runtime.clone(),
                self.runtime.socket_context(),
            ));
            predictable_array.add_interest_tid(tid);
            defer! { predictable_array.remove_interest_tid(tid); }
            predictable_array.start().await?;
            predictable_array
                .send_with_all(&packet, remote_mapped_addr)
                .await?;

            let rpc_source = self.rpc_source.clone();
            let punch_task = AbortOnDropHandle::new(tokio::spawn(
                Self::remote_send_hole_punch_packet_predictable(
                    rpc_source,
                    dst_peer_id,
                    base_port,
                    my_nat_info,
                    remote_mapped_addr,
                    public_ips.clone(),
                    tid,
                ),
            ));
            let ret_socket = self
                .check_hole_punch_result(
                    &predictable_array,
                    &packet,
                    tid,
                    remote_mapped_addr,
                    &punch_task,
                )
                .await?;

            let task_ret = punch_task.await;
            tracing::debug!(?ret_socket, ?task_ret, "predictable punch task got result");
            if let Some(socket) = ret_socket {
                return Ok(Some(socket));
            }
        }

        let udp_array = self.prepare_udp_array().await?;
        udp_array.add_interest_tid(tid);
        defer! { udp_array.remove_interest_tid(tid); }
        udp_array.send_with_all(&packet, remote_mapped_addr).await?;

        let rpc_source = self.rpc_source.clone();
        let punch_task =
            AbortOnDropHandle::new(tokio::spawn(Self::remote_send_hole_punch_packet_random(
                rpc_source,
                dst_peer_id,
                remote_mapped_addr,
                public_ips.clone(),
                tid,
                round,
                port_index,
            )));
        let ret_socket = self
            .check_hole_punch_result(&udp_array, &packet, tid, remote_mapped_addr, &punch_task)
            .await?;

        let punch_task_result = punch_task.await;
        tracing::debug!(?punch_task_result, ?ret_socket, "punch task got result");

        if let Ok(Some(next_port_idx)) = punch_task_result {
            *last_port_idx = next_port_idx as usize;
        } else {
            *last_port_idx = rand::random_range(..=usize::MAX);
        }

        Ok(ret_socket)
    }
}

pub struct UdpBothEasySymPunchClient<R, S>
where
    R: UdpHolePunchRuntime,
    S: UdpHolePunchRpcSource,
{
    runtime: Arc<R>,
    rpc_source: Arc<S>,
    stun: Arc<dyn StunInfoProvider>,
}

impl<R, S> UdpBothEasySymPunchClient<R, S>
where
    R: UdpHolePunchRuntime,
    S: UdpHolePunchRpcSource,
{
    pub fn new(runtime: Arc<R>, rpc_source: Arc<S>, stun: Arc<dyn StunInfoProvider>) -> Self {
        Self {
            runtime,
            rpc_source,
            stun,
        }
    }

    #[tracing::instrument(ret, skip(self))]
    pub async fn do_hole_punching(
        &self,
        dst_peer_id: PeerId,
        my_nat_info: UdpNatType,
        peer_nat_info: UdpNatType,
        is_busy: &mut bool,
    ) -> UdpHolePunchClientResult<Option<UdpPunchSocket>> {
        *is_busy = false;

        let udp_array = UdpSocketArray::new_with_context(
            UDP_ARRAY_SIZE_FOR_BOTH_EASY_SYM,
            self.runtime.clone(),
            self.runtime.socket_context(),
        );
        udp_array.start().await?;

        let cur_mapped_addr = self.stun.get_udp_port_mapping(0).await?;
        let my_public_ip = match cur_mapped_addr.ip() {
            IpAddr::V4(v4) => v4,
            _ => {
                return Err(anyhow::anyhow!("ipv6 is not supported").into());
            }
        };
        let me_is_incremental = my_nat_info
            .get_inc_of_easy_sym()
            .ok_or(anyhow::anyhow!("me_is_incremental is required"))?;
        let peer_is_incremental = peer_nat_info
            .get_inc_of_easy_sym()
            .ok_or(anyhow::anyhow!("peer_is_incremental is required"))?;

        let tid = rand::random();
        udp_array.add_interest_tid(tid);

        let remote_ret = self
            .rpc_source
            .rpc_stub(dst_peer_id)
            .send_punch_packet_both_easy_sym(
                punch_rpc_controller(),
                SendPunchPacketBothEasySymRequest {
                    transaction_id: tid,
                    public_ip: Some(my_public_ip.into()),
                    dst_port_num: apply_peer_easy_sym_port_offset(
                        cur_mapped_addr.port(),
                        me_is_incremental,
                    ) as u32,
                    udp_socket_count: UDP_ARRAY_SIZE_FOR_BOTH_EASY_SYM as u32,
                    wait_time_ms: REMOTE_WAIT_TIME_MS as u32,
                },
            )
            .await?;

        if remote_ret.is_busy {
            *is_busy = true;
            return Err(anyhow::anyhow!("remote is busy").into());
        }

        let mut remote_mapped_addr = SocketAddr::from(
            remote_ret
                .base_mapped_addr
                .ok_or(anyhow::anyhow!("remote_mapped_addr is required"))?,
        );

        let now = Instant::now();
        let punch_packet = new_hole_punch_packet(tid, HOLE_PUNCH_PACKET_BODY_LEN).into_bytes();
        remote_mapped_addr.set_port(apply_peer_easy_sym_port_offset(
            remote_mapped_addr.port(),
            peer_is_incremental,
        ));
        tracing::debug!(
            ?remote_mapped_addr,
            ?remote_ret,
            "start send hole punch packet for both easy sym"
        );

        'candidates: while now.elapsed().as_millis() < (REMOTE_WAIT_TIME_MS + 1000).into() {
            udp_array
                .send_with_all(&punch_packet, remote_mapped_addr)
                .await?;

            let mut next_socket = udp_array
                .wait_for_hit_or_sleep(tid, std::time::Duration::from_millis(100))
                .await;

            if next_socket.is_none() {
                tracing::trace!(
                    ?remote_mapped_addr,
                    ?tid,
                    "no punched socket found, send some more hole punch packets"
                );
                continue;
            }

            while let Some(socket) = next_socket {
                let target_addr = socket.remote_addr;
                tracing::info!(
                    ?socket,
                    ?target_addr,
                    ?remote_mapped_addr,
                    ?tid,
                    "got punched socket in both easy sym"
                );

                match crate::foundation::time::timeout(
                    BOTH_EASY_SYM_CANDIDATE_CONNECT_TIMEOUT,
                    connect_with_punch_probes(
                        self.runtime.as_ref(),
                        socket.socket.clone(),
                        target_addr,
                        &punch_packet,
                        true,
                    ),
                )
                .await
                {
                    Ok(Ok(Some(connected))) => return Ok(Some(connected)),
                    Ok(Ok(None)) | Err(_) => {}
                    Ok(Err(UdpHolePunchClientError::Other(e)))
                        if e.is::<UdpSessionSetupError>() =>
                    {
                        tracing::warn!(%e, "discarding punched UDP socket");
                        next_socket = udp_array.try_fetch_punched_socket(tid);
                        continue;
                    }
                    Ok(Err(e)) => return Err(e),
                }
                udp_array.add_new_socket(socket.socket).await?;
                if now.elapsed().as_millis() >= (REMOTE_WAIT_TIME_MS + 1000).into() {
                    break 'candidates;
                }
                next_socket = udp_array.try_fetch_punched_socket(tid);
            }
        }

        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use async_trait::async_trait;

    use super::*;
    use crate::{
        proto::{
            common::{NatType, StunInfo, Void},
            peer_rpc::{
                SelectPunchListenerResponse, SendPunchPacketBothEasySymResponse,
                SendPunchPacketHardSymResponse, UdpHolePunchRpc,
            },
        },
        socket::udp::VirtualUdpSocket,
    };

    struct MockSocket {
        local_addr: SocketAddr,
        incoming: std::sync::Mutex<std::collections::VecDeque<(Vec<u8>, SocketAddr)>>,
        incoming_notify: tokio::sync::Notify,
        sent: std::sync::Mutex<Vec<(Vec<u8>, SocketAddr)>>,
        drop_syn_packets: AtomicUsize,
        required_punch_packets: AtomicUsize,
    }

    impl VirtualUdpSocket for MockSocket {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.local_addr)
        }

        fn prepare_session(&self) -> io::Result<()> {
            Ok(())
        }

        async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<usize> {
            self.sent.lock().unwrap().push((data.to_vec(), addr));
            if crate::packet::hole_punch_packet_tid(data, HOLE_PUNCH_PACKET_BODY_LEN).is_some()
                && self.required_punch_packets.load(Ordering::Relaxed) != 0
            {
                self.required_punch_packets.fetch_sub(1, Ordering::Relaxed);
                self.incoming
                    .lock()
                    .unwrap()
                    .push_back((data.to_vec(), addr));
                self.incoming_notify.notify_one();
            }
            if data.len() == 16 && data[4] == crate::packet::UdpPacketType::Syn as u8 {
                if self.required_punch_packets.load(Ordering::Relaxed) != 0 {
                    return Ok(data.len());
                }
                if self.drop_syn_packets.load(Ordering::Relaxed) != 0 {
                    self.drop_syn_packets.fetch_sub(1, Ordering::Relaxed);
                    return Ok(data.len());
                }
                let conn_id = u32::from_le_bytes(data[..4].try_into().unwrap());
                let magic = u64::from_le_bytes(data[8..].try_into().unwrap());
                self.incoming.lock().unwrap().push_back((
                    crate::socket::udp::new_sack_packet(conn_id, magic)
                        .into_bytes()
                        .to_vec(),
                    addr,
                ));
                self.incoming_notify.notify_one();
            }
            Ok(data.len())
        }

        async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            loop {
                if let Some((data, addr)) = self.incoming.lock().unwrap().pop_front() {
                    let len = data.len().min(buf.len());
                    buf[..len].copy_from_slice(&data[..len]);
                    return Ok((len, addr));
                }
                self.incoming_notify.notified().await;
            }
        }
    }

    struct MockRuntime {
        bind_count: AtomicUsize,
        resolve_count: AtomicUsize,
        bind_options: tokio::sync::Mutex<Vec<UdpBindOptions>>,
        sockets: std::sync::Mutex<Vec<std::sync::Weak<MockSocket>>>,
        drop_syn_packets: usize,
        required_punch_packets: usize,
    }

    impl MockRuntime {
        fn new() -> Self {
            Self {
                bind_count: AtomicUsize::new(0),
                resolve_count: AtomicUsize::new(0),
                bind_options: tokio::sync::Mutex::new(Vec::new()),
                sockets: std::sync::Mutex::new(Vec::new()),
                drop_syn_packets: 0,
                required_punch_packets: 0,
            }
        }
    }

    #[async_trait]
    impl UdpHolePunchRuntime for MockRuntime {
        type Socket = MockSocket;

        async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
            self.bind_options.lock().await.push(options);
            let bind_idx = self.bind_count.fetch_add(1, Ordering::Relaxed);
            let socket = Arc::new(MockSocket {
                local_addr: SocketAddr::from(([127, 0, 0, 1], 10000 + bind_idx as u16)),
                incoming: std::sync::Mutex::new(std::collections::VecDeque::new()),
                incoming_notify: tokio::sync::Notify::new(),
                sent: std::sync::Mutex::new(Vec::new()),
                drop_syn_packets: AtomicUsize::new(self.drop_syn_packets),
                required_punch_packets: AtomicUsize::new(self.required_punch_packets),
            });
            self.sockets.lock().unwrap().push(Arc::downgrade(&socket));
            Ok(socket)
        }

        async fn resolve_udp_public_addr(
            &self,
            socket: Arc<Self::Socket>,
        ) -> anyhow::Result<super::super::UdpResolvedPublicAddr> {
            assert_eq!(socket.local_addr()?.port(), 10000);
            self.resolve_count.fetch_add(1, Ordering::Relaxed);
            Ok(super::super::UdpResolvedPublicAddr {
                mapped_addr: SocketAddr::from(([203, 0, 113, 1], 40000)),
                port_mapping_lease: None,
            })
        }

        async fn create_listener(
            &self,
        ) -> anyhow::Result<super::super::UdpPunchListener<Self::Socket>> {
            unimplemented!("not used by cone client tests")
        }

        async fn connect_with_socket(
            &self,
            socket: Arc<Self::Socket>,
            remote: SocketAddr,
        ) -> anyhow::Result<UdpPunchSocket> {
            let (session, layer) = crate::socket::udp::UdpSessionLayer::new(socket)?
                .connect_owned(remote)
                .await?;
            Ok(UdpPunchSocket::new(session, remote, layer))
        }
    }

    #[derive(Default)]
    struct MockStunInfoProvider {
        port_mapping_count: AtomicUsize,
    }

    #[async_trait]
    impl StunInfoProvider for MockStunInfoProvider {
        fn get_stun_info(&self) -> StunInfo {
            StunInfo {
                public_ip: vec!["127.0.0.1".to_string()],
                ..Default::default()
            }
        }

        async fn get_udp_port_mapping(&self, _port: u16) -> anyhow::Result<SocketAddr> {
            self.port_mapping_count.fetch_add(1, Ordering::Relaxed);
            Ok(SocketAddr::from(([203, 0, 113, 1], 10000)))
        }

        async fn get_tcp_port_mapping(&self, _port: u16) -> anyhow::Result<SocketAddr> {
            unreachable!("TCP mapping is not used by UDP hole-punch tests")
        }

        fn update_stun_info(&self) {}
    }

    struct RejectingRpc;

    impl UdpHolePunchRpcSource for RejectingRpc {
        fn rpc_stub(
            &self,
            _dst_peer_id: PeerId,
        ) -> Box<dyn UdpHolePunchRpc<Controller = BaseController> + Send + Sync + 'static> {
            Box::new(RejectingRpc)
        }
    }

    #[async_trait]
    impl UdpHolePunchRpc for RejectingRpc {
        type Controller = BaseController;

        async fn select_punch_listener(
            &self,
            _controller: BaseController,
            _request: SelectPunchListenerRequest,
        ) -> rpc_types::error::Result<SelectPunchListenerResponse> {
            Err(rpc_types::error::Error::InvalidServiceKey(
                "UdpHolePunchRpc".to_owned(),
                "UdpHolePunchRpc".to_owned(),
            ))
        }

        async fn send_punch_packet_cone(
            &self,
            _controller: BaseController,
            _request: SendPunchPacketConeRequest,
        ) -> rpc_types::error::Result<Void> {
            Ok(Void::default())
        }

        async fn send_punch_packet_hard_sym(
            &self,
            _controller: BaseController,
            _request: SendPunchPacketHardSymRequest,
        ) -> rpc_types::error::Result<SendPunchPacketHardSymResponse> {
            unimplemented!("not used by cone client tests")
        }

        async fn send_punch_packet_easy_sym(
            &self,
            _controller: BaseController,
            _request: SendPunchPacketEasySymRequest,
        ) -> rpc_types::error::Result<Void> {
            unimplemented!("not used by cone client tests")
        }

        async fn send_punch_packet_both_easy_sym(
            &self,
            _controller: BaseController,
            _request: SendPunchPacketBothEasySymRequest,
        ) -> rpc_types::error::Result<SendPunchPacketBothEasySymResponse> {
            unimplemented!("not used by cone client tests")
        }
    }

    #[tokio::test]
    async fn cone_punch_does_not_bind_or_resolve_before_listener_rpc_succeeds() {
        let runtime = Arc::new(MockRuntime::new());
        let rpc_source = Arc::new(RejectingRpc);

        let err = punch_cone_to_cone(runtime.clone(), rpc_source, 2)
            .await
            .unwrap_err();

        assert!(matches!(
            err,
            UdpHolePunchClientError::Rpc(rpc_types::error::Error::InvalidServiceKey(_, _))
        ));
        assert_eq!(runtime.bind_count.load(Ordering::Relaxed), 0);
        assert_eq!(runtime.resolve_count.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn rpc_controllers_preserve_wire_timeouts() {
        assert_eq!(BaseController::default().timeout_ms, 5000);
        assert_eq!(punch_rpc_controller().timeout_ms, 4000);
        assert_eq!(punch_rpc_controller().trace_id, 0);
    }

    #[tokio::test]
    async fn default_direct_connect_bind_uses_direct_connect_purpose() {
        let runtime = MockRuntime::new();

        let socket = runtime.bind_direct_connect_udp().await.unwrap();

        assert_eq!(socket.local_addr().unwrap().port(), 10000);
        let bind_options = runtime.bind_options.lock().await;
        assert_eq!(
            bind_options.as_slice(),
            &[UdpBindOptions::direct_connect().with_ip_version(crate::socket::IpVersion::V4)]
        );
    }

    struct RecordingRpcState {
        listener_requests: tokio::sync::Mutex<Vec<SelectPunchListenerRequest>>,
        confirm_transaction_id: bool,
        easy_requests: tokio::sync::Mutex<Vec<SendPunchPacketEasySymRequest>>,
        hard_requests: tokio::sync::Mutex<Vec<SendPunchPacketHardSymRequest>>,
        both_requests: tokio::sync::Mutex<Vec<SendPunchPacketBothEasySymRequest>>,
        both_response: SendPunchPacketBothEasySymResponse,
        next_port_index: u32,
    }

    #[derive(Clone)]
    struct RecordingRpc(Arc<RecordingRpcState>);

    #[tokio::test]
    async fn cone_connects_without_reverse_hole_punch_and_retries_dropped_syn() {
        for (drop_syn_packets, confirm_transaction_id) in
            [(0, true), (1, true), (0, false), (1, false)]
        {
            let mut runtime = MockRuntime::new();
            runtime.drop_syn_packets = drop_syn_packets;
            let runtime = Arc::new(runtime);
            let rpc = Arc::new(RecordingRpc::new(0).with_confirm_tid(confirm_transaction_id));
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                punch_cone_to_cone(runtime.clone(), rpc.clone(), 2),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            assert_eq!(runtime.bind_count.load(Ordering::Relaxed), 1);
            assert_eq!(runtime.resolve_count.load(Ordering::Relaxed), 1);
            let tid = rpc.0.listener_requests.lock().await[0]
                .transaction_id
                .unwrap();
            let socket = runtime.sockets.lock().unwrap()[0].upgrade().unwrap();
            let sent = socket.sent.lock().unwrap();
            let syns = sent
                .iter()
                .filter(|(packet, _)| packet[4] == crate::packet::UdpPacketType::Syn as u8)
                .count();
            assert_eq!(syns, drop_syn_packets + 1);
            assert!(sent.iter().any(|(packet, _)| {
                crate::packet::hole_punch_packet_tid(packet, HOLE_PUNCH_PACKET_BODY_LEN)
                    == Some(tid)
            }));
            assert!(
                sent.iter()
                    .all(|(_, addr)| *addr == SocketAddr::from(([127, 0, 0, 1], 30000)))
            );
            drop(sent);
            drop(result);
        }
    }

    #[tokio::test]
    async fn cancelling_cone_connect_releases_socket_and_receive_task() {
        let mut runtime = MockRuntime::new();
        runtime.drop_syn_packets = usize::MAX;
        let runtime = Arc::new(runtime);
        let task_runtime = runtime.clone();
        let task = tokio::spawn(async move {
            punch_cone_to_cone(task_runtime, Arc::new(RecordingRpc::new(0)), 2).await
        });
        let socket = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                let socket = runtime
                    .sockets
                    .lock()
                    .unwrap()
                    .first()
                    .and_then(std::sync::Weak::upgrade);
                if let Some(socket) = socket
                    && socket
                        .sent
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|(packet, _)| packet[4] == crate::packet::UdpPacketType::Syn as u8)
                {
                    break socket;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let weak = Arc::downgrade(&socket);
        drop(socket);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while weak.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    impl RecordingRpc {
        fn new(next_port_index: u32) -> Self {
            Self(Arc::new(RecordingRpcState {
                listener_requests: tokio::sync::Mutex::new(Vec::new()),
                confirm_transaction_id: true,
                easy_requests: tokio::sync::Mutex::new(Vec::new()),
                hard_requests: tokio::sync::Mutex::new(Vec::new()),
                both_requests: tokio::sync::Mutex::new(Vec::new()),
                both_response: SendPunchPacketBothEasySymResponse {
                    is_busy: false,
                    base_mapped_addr: Some(SocketAddr::from(([127, 0, 0, 1], 40144)).into()),
                },
                next_port_index,
            }))
        }

        fn with_confirm_tid(mut self, confirm_transaction_id: bool) -> Self {
            Arc::get_mut(&mut self.0).unwrap().confirm_transaction_id = confirm_transaction_id;
            self
        }

        fn with_both_response(mut self, both_response: SendPunchPacketBothEasySymResponse) -> Self {
            Arc::get_mut(&mut self.0).unwrap().both_response = both_response;
            self
        }
    }

    impl UdpHolePunchRpcSource for RecordingRpc {
        fn rpc_stub(
            &self,
            _dst_peer_id: PeerId,
        ) -> Box<dyn UdpHolePunchRpc<Controller = BaseController> + Send + Sync + 'static> {
            Box::new(self.clone())
        }
    }

    #[async_trait]
    impl UdpHolePunchRpc for RecordingRpc {
        type Controller = BaseController;

        async fn select_punch_listener(
            &self,
            _controller: BaseController,
            request: SelectPunchListenerRequest,
        ) -> rpc_types::error::Result<SelectPunchListenerResponse> {
            let transaction_id = self
                .0
                .confirm_transaction_id
                .then_some(request.transaction_id)
                .flatten();
            self.0.listener_requests.lock().await.push(request);
            Ok(SelectPunchListenerResponse {
                listener_mapped_addr: Some(SocketAddr::from(([127, 0, 0, 1], 30000)).into()),
                transaction_id,
            })
        }

        async fn send_punch_packet_cone(
            &self,
            _controller: BaseController,
            _request: SendPunchPacketConeRequest,
        ) -> rpc_types::error::Result<Void> {
            Ok(Void::default())
        }

        async fn send_punch_packet_hard_sym(
            &self,
            _controller: BaseController,
            request: SendPunchPacketHardSymRequest,
        ) -> rpc_types::error::Result<SendPunchPacketHardSymResponse> {
            self.0.hard_requests.lock().await.push(request);
            Ok(SendPunchPacketHardSymResponse {
                next_port_index: self.0.next_port_index,
            })
        }

        async fn send_punch_packet_easy_sym(
            &self,
            _controller: BaseController,
            request: SendPunchPacketEasySymRequest,
        ) -> rpc_types::error::Result<Void> {
            self.0.easy_requests.lock().await.push(request);
            Ok(Void::default())
        }

        async fn send_punch_packet_both_easy_sym(
            &self,
            _controller: BaseController,
            request: SendPunchPacketBothEasySymRequest,
        ) -> rpc_types::error::Result<SendPunchPacketBothEasySymResponse> {
            self.0.both_requests.lock().await.push(request);
            Ok(self.0.both_response)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn sym_to_cone_easy_sym_uses_port_mapping_in_predictable_request() {
        let runtime = Arc::new(MockRuntime::new());
        let rpc = Arc::new(RecordingRpc::new(42));
        let stun = Arc::new(MockStunInfoProvider::default());
        let client = UdpSymToConePunchClient::new(runtime.clone(), rpc.clone(), stun.clone());

        let mut last_port_idx = 7;
        let ret = client
            .do_hole_punching(2, 3, &mut last_port_idx, NatType::SymmetricEasyInc.into())
            .await
            .unwrap();

        assert!(ret.is_none());
        assert_eq!(stun.port_mapping_count.load(Ordering::Relaxed), 1);

        let easy_requests = rpc.0.easy_requests.lock().await;
        assert_eq!(easy_requests.len(), 1);
        let req = &easy_requests[0];
        assert_eq!(
            SocketAddr::from(req.listener_mapped_addr.unwrap()),
            SocketAddr::from(([127, 0, 0, 1], 30000))
        );
        assert_eq!(
            req.public_ips
                .iter()
                .copied()
                .map(Ipv4Addr::from)
                .collect::<Vec<_>>(),
            vec![Ipv4Addr::new(127, 0, 0, 1)]
        );
        assert_eq!(req.base_port_num, 10000);
        assert_eq!(req.max_port_num, EASY_SYM_PREDICTABLE_MAX_PORT_NUM);
        assert!(req.is_incremental);

        let hard_requests = rpc.0.hard_requests.lock().await;
        assert_eq!(hard_requests.len(), 1);
        assert_eq!(last_port_idx, 42);
        drop(hard_requests);
        drop(easy_requests);

        client
            .do_hole_punching(2, 5, &mut last_port_idx, NatType::SymmetricEasyInc.into())
            .await
            .unwrap();
        assert_eq!(stun.port_mapping_count.load(Ordering::Relaxed), 2);
        assert_eq!(
            runtime.bind_count.load(Ordering::Relaxed),
            UDP_ARRAY_SIZE_FOR_HARD_SYM + 2 * UDP_ARRAY_SIZE_FOR_EASY_SYM_PREDICTABLE
        );
    }

    #[tokio::test(start_paused = true)]
    async fn sym_to_cone_hard_sym_sends_random_request_and_updates_port_index() {
        let runtime = Arc::new(MockRuntime::new());
        let rpc = Arc::new(RecordingRpc::new(321));
        let stun = Arc::new(MockStunInfoProvider::default());
        let client = UdpSymToConePunchClient::new(runtime.clone(), rpc.clone(), stun.clone());

        let mut last_port_idx = 123;
        let ret = client
            .do_hole_punching(2, 3, &mut last_port_idx, NatType::Symmetric.into())
            .await
            .unwrap();

        assert!(ret.is_none());
        assert_eq!(stun.port_mapping_count.load(Ordering::Relaxed), 0);
        assert!(rpc.0.easy_requests.lock().await.is_empty());

        let hard_requests = rpc.0.hard_requests.lock().await;
        assert_eq!(hard_requests.len(), 1);
        let req = &hard_requests[0];
        assert_eq!(
            SocketAddr::from(req.listener_mapped_addr.unwrap()),
            SocketAddr::from(([127, 0, 0, 1], 30000))
        );
        assert_eq!(
            req.public_ips
                .iter()
                .copied()
                .map(Ipv4Addr::from)
                .collect::<Vec<_>>(),
            vec![Ipv4Addr::new(127, 0, 0, 1)]
        );
        assert_eq!(req.round, 3);
        assert_eq!(req.port_index, 123);
        assert_eq!(last_port_idx, 321);
    }

    #[test]
    fn both_easy_sym_port_offset_stays_in_valid_port_range() {
        for (base, incremental, expected) in [
            (10000, true, 10020),
            (10000, false, 9980),
            (65516, true, 65535),
            (65530, true, 65535),
            (65535, true, 65535),
            (20, false, 1),
            (10, false, 1),
            (1, false, 1),
        ] {
            assert_eq!(apply_peer_easy_sym_port_offset(base, incremental), expected);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn timed_out_candidate_can_reenter_array_without_an_old_reader() {
        use crate::socket::udp::{UdpSessionConnectError, UdpSessionSocket};

        let runtime = Arc::new(MockRuntime::new());
        let socket = runtime
            .bind_udp(UdpBindOptions::hole_punch_candidate())
            .await
            .unwrap();
        let remote = SocketAddr::from(([203, 0, 113, 1], 30000));
        socket.drop_syn_packets.store(usize::MAX, Ordering::Relaxed);
        let error = runtime
            .connect_with_socket(socket.clone(), remote)
            .await
            .unwrap_err();
        assert!(matches!(
            error.downcast_ref(),
            Some(UdpSessionConnectError::Timeout)
        ));
        // 在让出执行权前检查，已取消但尚未回收的读取任务仍持有 Arc。
        assert_eq!(Arc::strong_count(&socket), 1);

        let array = UdpSocketArray::new_with_context(1, runtime.clone(), runtime.socket_context());
        let tid = 7;
        array.add_interest_tid(tid);
        array.add_new_socket(socket.clone()).await.unwrap();
        socket.incoming.lock().unwrap().push_back((
            new_hole_punch_packet(tid, HOLE_PUNCH_PACKET_BODY_LEN)
                .into_bytes()
                .to_vec(),
            remote,
        ));
        socket.incoming_notify.notify_one();
        let hit = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                if let Some(hit) = array.try_fetch_punched_socket(tid) {
                    break hit;
                }
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        assert!(Arc::ptr_eq(&hit.socket, &socket));
        socket.drop_syn_packets.store(0, Ordering::Relaxed);
        let (connected, _) = runtime
            .connect_with_socket(hit.socket, hit.remote_addr)
            .await
            .unwrap()
            .into_connected();
        assert_eq!(connected.session().local_addr().unwrap(), socket.local_addr);
        assert_eq!(connected.session().peer_addr().unwrap(), remote);
        assert_eq!(runtime.bind_count.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn sym_to_cone_replenishes_candidates_after_connected_socket_is_dropped() {
        let runtime = Arc::new(MockRuntime::new());
        let client = UdpSymToConePunchClient::new(
            runtime.clone(),
            Arc::new(RecordingRpc::new(0)),
            Arc::new(MockStunInfoProvider::default()),
        );
        let array = client.prepare_udp_array().await.unwrap();
        let remote = SocketAddr::from(([203, 0, 113, 1], 30000));

        for tid in 0..=UDP_ARRAY_SIZE_FOR_HARD_SYM as u32 {
            array.add_interest_tid(tid);
            let socket = runtime
                .sockets
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .upgrade()
                .unwrap();
            socket.incoming.lock().unwrap().push_back((
                new_hole_punch_packet(tid, HOLE_PUNCH_PACKET_BODY_LEN)
                    .into_bytes()
                    .to_vec(),
                remote,
            ));
            socket.incoming_notify.notify_one();
            drop(socket);
            let punched = tokio::time::timeout(std::time::Duration::from_secs(1), async {
                loop {
                    if let Some(socket) = array.try_fetch_punched_socket(tid) {
                        break socket;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            array.remove_interest_tid(tid);
            let connected = runtime
                .connect_with_socket(punched.socket, remote)
                .await
                .unwrap();
            // 模拟 UDP 握手成功、随后对端接纳失败的情形。
            drop(connected);

            assert!(Arc::ptr_eq(
                &array,
                &client.prepare_udp_array().await.unwrap()
            ));
            assert_eq!(
                runtime.bind_count.load(Ordering::Relaxed),
                UDP_ARRAY_SIZE_FOR_HARD_SYM + tid as usize + 1,
            );
        }
    }

    #[tokio::test]
    async fn both_easy_sym_keeps_probing_hit_until_remote_listener_is_ready() {
        let mut runtime = MockRuntime::new();
        // 首轮探测已收到反向包，对端仍需更多探测才能切换到可接收 SYN 的会话监听器。
        runtime.required_punch_packets = 6;
        let runtime = Arc::new(runtime);
        let client = UdpBothEasySymPunchClient::new(
            runtime,
            Arc::new(RecordingRpc::new(0)),
            Arc::new(MockStunInfoProvider::default()),
        );
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.do_hole_punching(
                2,
                NatType::SymmetricEasyInc.into(),
                NatType::SymmetricEasyInc.into(),
                &mut false,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(result.is_some());
    }

    #[tokio::test]
    async fn both_easy_sym_sends_remote_request_and_reports_busy() {
        let runtime = Arc::new(MockRuntime::new());
        let stun = Arc::new(MockStunInfoProvider::default());
        let rpc = Arc::new(RecordingRpc::new(0).with_both_response(
            SendPunchPacketBothEasySymResponse {
                is_busy: true,
                base_mapped_addr: None,
            },
        ));
        let client = UdpBothEasySymPunchClient::new(runtime.clone(), rpc.clone(), stun.clone());

        let mut is_busy = false;
        let err = client
            .do_hole_punching(
                2,
                NatType::SymmetricEasyInc.into(),
                NatType::SymmetricEasyDec.into(),
                &mut is_busy,
            )
            .await
            .unwrap_err();

        assert!(is_busy);
        assert!(err.to_string().contains("remote is busy"));
        assert_eq!(stun.port_mapping_count.load(Ordering::Relaxed), 1);
        assert_eq!(
            runtime.bind_count.load(Ordering::Relaxed),
            UDP_ARRAY_SIZE_FOR_BOTH_EASY_SYM
        );

        let both_requests = rpc.0.both_requests.lock().await;
        assert_eq!(both_requests.len(), 1);
        let req = &both_requests[0];
        assert_eq!(
            Ipv4Addr::from(req.public_ip.unwrap()),
            Ipv4Addr::new(203, 0, 113, 1)
        );
        assert_eq!(req.dst_port_num, 10020);
        assert_eq!(
            req.udp_socket_count,
            UDP_ARRAY_SIZE_FOR_BOTH_EASY_SYM as u32
        );
        assert_eq!(req.wait_time_ms, REMOTE_WAIT_TIME_MS as u32);
    }
}
