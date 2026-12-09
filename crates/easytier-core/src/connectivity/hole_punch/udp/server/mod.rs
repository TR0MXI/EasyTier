mod both_easy_sym;
mod common;
mod cone;
mod symmetric;
#[cfg(test)]
mod tests;

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use rand::seq::SliceRandom as _;
use tokio::sync::{RwLock, RwLockReadGuard};

use crate::{
    connectivity::stun::StunInfoProvider,
    proto::{
        common::Void,
        peer_rpc::{
            SelectPunchListenerRequest, SelectPunchListenerResponse,
            SendPunchPacketBothEasySymRequest, SendPunchPacketBothEasySymResponse,
            SendPunchPacketConeRequest, SendPunchPacketEasySymRequest,
            SendPunchPacketHardSymRequest, SendPunchPacketHardSymResponse, UdpHolePunchRpc,
        },
        rpc_types::{self, controller::BaseController},
    },
};

use super::{UdpHolePunchRuntime, UdpHolePunchTransportSink, UdpSymPunchLock};

pub use both_easy_sym::UdpBothEasySymPunchServer;
pub use common::UdpHolePunchServerCommon;
pub use cone::send_cone_hole_punch_packets;

const MAX_K1_FOR_RANDOM_HARD_SYM: u32 = 180;
// 先选候选，再准备本地套接字并运行 STUN。与监听器共用选择有效期，让被放弃的准备自然过期。
const PREPARED_CONE_PUNCH_TIMEOUT: Duration = Duration::from_secs(30);

pub struct UdpHolePunchServer<R, T>
where
    R: UdpHolePunchRuntime,
    T: UdpHolePunchTransportSink + 'static,
{
    sym_punch_lock: UdpSymPunchLock,
    common: Arc<UdpHolePunchServerCommon<R, T>>,
    both_easy_sym_server: UdpBothEasySymPunchServer<R, T>,
    shuffled_port_vec: Arc<Vec<u16>>,
    admission: RwLock<()>,
    stopping: AtomicBool,
}

impl<R, T> UdpHolePunchServer<R, T>
where
    R: UdpHolePunchRuntime,
    T: UdpHolePunchTransportSink + 'static,
{
    pub fn new(
        runtime: Arc<R>,
        stun: Arc<dyn StunInfoProvider>,
        transport_sink: Arc<T>,
        sym_punch_lock: UdpSymPunchLock,
    ) -> Self {
        let common = Arc::new(UdpHolePunchServerCommon::new(
            runtime.clone(),
            stun.clone(),
            transport_sink.clone(),
        ));
        let both_easy_sym_common =
            Arc::new(UdpHolePunchServerCommon::new(runtime, stun, transport_sink));
        let both_easy_sym_server = UdpBothEasySymPunchServer::new(both_easy_sym_common);
        let mut shuffled_port_vec: Vec<u16> = (1024..=65535).collect();
        shuffled_port_vec.shuffle(&mut rand::rng());

        Self {
            sym_punch_lock,
            common,
            both_easy_sym_server,
            shuffled_port_vec: Arc::new(shuffled_port_vec),
            admission: RwLock::new(()),
            stopping: AtomicBool::new(true),
        }
    }

    pub async fn start(&self) {
        let _admission = self.admission.write().await;
        if !self.stopping.load(Ordering::Acquire) {
            return;
        }
        self.stop_inner().await;
        self.common.start().await;
        self.both_easy_sym_server.common.start().await;
        self.stopping.store(false, Ordering::Release);
    }

    pub fn begin_stop(&self) {
        self.stopping.store(true, Ordering::Release);
    }

    pub async fn stop(&self) {
        self.begin_stop();
        let _admission = self.admission.write().await;
        self.stopping.store(true, Ordering::Release);
        self.stop_inner().await;
    }

    pub(crate) fn clear_port_mapping_cooldown(&self) {
        self.common.clear_port_mapping_cooldown();
    }

    async fn stop_inner(&self) {
        self.both_easy_sym_server.stop().await;
        self.both_easy_sym_server.common.stop().await;
        self.common.stop().await;
    }

    async fn admit(&self) -> rpc_types::error::Result<RwLockReadGuard<'_, ()>> {
        if self.stopping.load(Ordering::Acquire) {
            return Err(anyhow::anyhow!("udp hole punch server is stopping").into());
        }
        let guard = self.admission.read().await;
        if self.stopping.load(Ordering::Acquire) {
            return Err(anyhow::anyhow!("udp hole punch server is stopping").into());
        }
        Ok(guard)
    }

    fn try_lock_sym_punch(&self) -> rpc_types::error::Result<tokio::sync::OwnedMutexGuard<()>> {
        self.sym_punch_lock
            .try_lock()
            .map_err(|_| anyhow::anyhow!("sym punch lock is busy").into())
    }
}

#[async_trait::async_trait]
impl<R, T> UdpHolePunchRpc for UdpHolePunchServer<R, T>
where
    R: UdpHolePunchRuntime,
    T: UdpHolePunchTransportSink + 'static,
{
    type Controller = BaseController;

    async fn select_punch_listener(
        &self,
        _controller: BaseController,
        input: SelectPunchListenerRequest,
    ) -> rpc_types::error::Result<SelectPunchListenerResponse> {
        let _admission = self.admit().await?;
        let mapped_addr = self
            .common
            .select_listener(input.force_new, input.prefer_port_mapping)
            .await
            .ok_or_else(|| anyhow::anyhow!("no listener available"))?;

        if let Some(transaction_id) = input.transaction_id {
            self.common
                .prepare_hole_punch(&mapped_addr, transaction_id)
                .await?;
        }

        Ok(SelectPunchListenerResponse {
            listener_mapped_addr: Some(mapped_addr.into()),
            transaction_id: input.transaction_id,
        })
    }

    async fn send_punch_packet_cone(
        &self,
        _controller: BaseController,
        input: SendPunchPacketConeRequest,
    ) -> rpc_types::error::Result<Void> {
        let listener_mapped_addr =
            SocketAddr::from(input.listener_mapped_addr.ok_or_else(|| {
                anyhow::anyhow!("send_punch_packet_for_cone request missing listener_mapped_addr")
            })?);
        let dest_addr = SocketAddr::from(input.dest_addr.ok_or_else(|| {
            anyhow::anyhow!("send_punch_packet_for_cone request missing dest_addr")
        })?);
        let _admission = self.admit().await?;
        let (listener, observer) = self
            .common
            .observe_hole_punch(&listener_mapped_addr, input.transaction_id)
            .await?;
        send_cone_hole_punch_packets(listener, dest_addr, &input, observer).await?;
        Ok(Void::default())
    }

    async fn send_punch_packet_hard_sym(
        &self,
        _controller: BaseController,
        input: SendPunchPacketHardSymRequest,
    ) -> rpc_types::error::Result<SendPunchPacketHardSymResponse> {
        let listener_mapped_addr =
            SocketAddr::from(input.listener_mapped_addr.ok_or_else(|| {
                anyhow::anyhow!("try_punch_symmetric request missing listener_addr")
            })?);
        let _admission = self.admit().await?;
        let _locked = self.try_lock_sym_punch()?;
        Ok(self
            .send_punch_packet_hard_sym_inner(listener_mapped_addr, input)
            .await?)
    }

    async fn send_punch_packet_easy_sym(
        &self,
        _controller: BaseController,
        input: SendPunchPacketEasySymRequest,
    ) -> rpc_types::error::Result<Void> {
        let listener_mapped_addr =
            SocketAddr::from(input.listener_mapped_addr.ok_or_else(|| {
                anyhow::anyhow!("send_punch_packet_easy_sym request missing listener_addr")
            })?);
        let _admission = self.admit().await?;
        let _locked = self.try_lock_sym_punch()?;
        self.send_punch_packet_easy_sym_inner(listener_mapped_addr, input)
            .await?;
        Ok(Void::default())
    }

    async fn send_punch_packet_both_easy_sym(
        &self,
        _controller: BaseController,
        input: SendPunchPacketBothEasySymRequest,
    ) -> rpc_types::error::Result<SendPunchPacketBothEasySymResponse> {
        let public_ip = Ipv4Addr::from(
            input
                .public_ip
                .ok_or_else(|| anyhow::anyhow!("public_ip is required"))?,
        );
        let _admission = self.admit().await?;
        let _locked = self.try_lock_sym_punch()?;
        Ok(self
            .both_easy_sym_server
            .send_punch_packet_both_easy_sym(public_ip, input)
            .await?)
    }
}
