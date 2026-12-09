use std::{sync::Arc, time::Duration};

use anyhow::Error;
use easytier_utils::collections::ExpiringSet;
use tokio::{
    sync::{Mutex, OwnedMutexGuard, TryLockError},
    task::JoinHandle,
};

use crate::{
    config::PeerId,
    connectivity::stun::StunInfoProvider,
    foundation::task::{ExternalTaskSignal, PeerTaskLauncher, PeerTaskManager},
    proto::{common::NatType, rpc_types},
};

use crate::connectivity::hole_punch::policy::BackOff;

use super::{
    BLACKLIST_TIMEOUT_SEC, UdpBothEasySymPunchClient, UdpHolePunchClientError,
    UdpHolePunchPeerSource, UdpHolePunchRpcSource, UdpHolePunchRuntime, UdpHolePunchTransportSink,
    UdpNatType, UdpPunchClientMethod, UdpPunchSocket, UdpPunchTaskInfo, UdpSymToConePunchClient,
    collect_udp_punch_tasks, punch_cone_to_cone,
};

#[derive(Clone, Default)]
pub struct UdpSymPunchLock {
    inner: Arc<Mutex<()>>,
}

impl UdpSymPunchLock {
    pub(crate) async fn lock(&self) -> OwnedMutexGuard<()> {
        self.inner.clone().lock_owned().await
    }

    pub(crate) fn try_lock(&self) -> Result<OwnedMutexGuard<()>, TryLockError> {
        self.inner.clone().try_lock_owned()
    }
}

const UDP_HOLE_PUNCH_BLACKLIST_TTL: Duration = Duration::from_secs(BLACKLIST_TIMEOUT_SEC);

struct UdpHolePunchConnectorData<P, S, T, R>
where
    P: UdpHolePunchPeerSource + 'static,
    S: UdpHolePunchRpcSource,
    T: UdpHolePunchTransportSink + 'static,
    R: UdpHolePunchRuntime,
{
    peer_source: Arc<P>,
    rpc_source: Arc<S>,
    transport_sink: Arc<T>,
    runtime: Arc<R>,
    stun: Arc<dyn StunInfoProvider>,
    sym_punch_lock: UdpSymPunchLock,
    blacklist: ExpiringSet<PeerId>,
    sym_to_cone_client: UdpSymToConePunchClient<R, S>,
    both_easy_sym_client: UdpBothEasySymPunchClient<R, S>,
}

impl<P, S, T, R> UdpHolePunchConnectorData<P, S, T, R>
where
    P: UdpHolePunchPeerSource + 'static,
    S: UdpHolePunchRpcSource,
    T: UdpHolePunchTransportSink + 'static,
    R: UdpHolePunchRuntime,
{
    fn should_skip_blacklisted(&self, peer_id: PeerId) -> bool {
        if self.blacklist.contains(&peer_id) {
            tracing::debug!(
                dst_peer_id = peer_id,
                "peer is blacklisted, skipping hole punching"
            );
            true
        } else {
            false
        }
    }

    fn map_client_result(
        &self,
        dst_peer_id: PeerId,
        ret: Result<Option<UdpPunchSocket>, UdpHolePunchClientError>,
    ) -> Result<Option<UdpPunchSocket>, Error> {
        match ret {
            Ok(ret) => Ok(ret),
            Err(UdpHolePunchClientError::Rpc(err)) => {
                if matches!(err, rpc_types::error::Error::InvalidServiceKey(_, _)) {
                    self.blacklist
                        .insert(dst_peer_id, UDP_HOLE_PUNCH_BLACKLIST_TTL);
                }
                Err(err.into())
            }
            Err(UdpHolePunchClientError::Other(err)) => Err(err),
        }
    }

    #[tracing::instrument(skip(self))]
    async fn handle_punch_result(
        &self,
        ret: Result<Option<UdpPunchSocket>, Error>,
        backoff: Option<&mut BackOff>,
        round: Option<&mut u32>,
    ) -> bool {
        let op = |rollback: bool| {
            if rollback {
                if let Some(backoff) = backoff {
                    backoff.rollback();
                }
                if let Some(round) = round {
                    *round = round.saturating_sub(1);
                }
            } else if let Some(round) = round {
                *round += 1;
            }
        };

        match ret {
            Ok(Some(socket)) => {
                let (connected, requested_url) = socket.into_connected();
                if let Err(err) = self
                    .transport_sink
                    .add_client_transport(connected, requested_url)
                    .await
                {
                    tracing::warn!(?err, "upgrade or add UDP hole-punch transport failed");
                    op(true);
                    false
                } else {
                    tracing::info!(
                        "hole punching transport admitted; awaiting liveness measurement"
                    );
                    true
                }
            }
            Ok(None) => {
                tracing::info!("hole punching failed, no punched socket");
                op(false);
                false
            }
            Err(err) => {
                tracing::info!(?err, "hole punching failed");
                // 持续性错误（如 STUN/信令超时）不回滚退避，避免卡死在最低间隔反复空转。
                op(false);
                false
            }
        }
    }

    #[tracing::instrument(skip(self))]
    async fn cone_to_cone(self: Arc<Self>, task_info: UdpPunchTaskInfo) -> Result<(), Error> {
        let mut backoff = BackOff::new(vec![0, 1000, 2000, 4000, 4000, 8000, 8000, 16000]);

        loop {
            backoff.sleep_for_next_backoff().await;

            if self.should_skip_blacklisted(task_info.dst_peer_id) {
                break;
            }

            let ret = punch_cone_to_cone(
                self.runtime.clone(),
                self.rpc_source.clone(),
                task_info.dst_peer_id,
            )
            .await;
            let ret = self.map_client_result(task_info.dst_peer_id, ret);

            if self
                .handle_punch_result(ret, Some(&mut backoff), None)
                .await
            {
                break;
            }
        }

        Ok(())
    }

    #[tracing::instrument(skip(self))]
    async fn sym_punch(
        self: Arc<Self>,
        task_info: UdpPunchTaskInfo,
        both_easy_sym: bool,
    ) -> Result<(), Error> {
        let mut backoff = BackOff::new(vec![0, 1000, 2000, 4000, 4000, 8000, 8000, 16000, 64000]);
        let mut round = 0_u32;
        let mut port_idx = rand::random_range(..=usize::MAX);

        loop {
            backoff.sleep_for_next_backoff().await;

            if self.should_skip_blacklisted(task_info.dst_peer_id) {
                break;
            }

            if round.is_multiple_of(4) {
                let ret = punch_cone_to_cone(
                    self.runtime.clone(),
                    self.rpc_source.clone(),
                    task_info.dst_peer_id,
                )
                .await;
                let ret = self.map_client_result(task_info.dst_peer_id, ret);
                if self.handle_punch_result(ret, None, None).await
                    || self.should_skip_blacklisted(task_info.dst_peer_id)
                {
                    break;
                }
            }

            let mut is_busy = false;
            let ret = {
                let _lock = self.sym_punch_lock.lock().await;
                if both_easy_sym {
                    self.both_easy_sym_client
                        .do_hole_punching(
                            task_info.dst_peer_id,
                            task_info.my_nat_type,
                            task_info.dst_nat_type,
                            &mut is_busy,
                        )
                        .await
                } else {
                    self.sym_to_cone_client
                        .do_hole_punching(
                            task_info.dst_peer_id,
                            round,
                            &mut port_idx,
                            task_info.my_nat_type,
                        )
                        .await
                }
            };
            let ret = self.map_client_result(task_info.dst_peer_id, ret);

            if is_busy {
                backoff.rollback();
            } else if self
                .handle_punch_result(ret, Some(&mut backoff), Some(&mut round))
                .await
            {
                break;
            }
        }

        Ok(())
    }
}

#[async_trait::async_trait]
impl<P, S, T, R> PeerTaskLauncher for Arc<UdpHolePunchConnectorData<P, S, T, R>>
where
    P: UdpHolePunchPeerSource + 'static,
    S: UdpHolePunchRpcSource,
    T: UdpHolePunchTransportSink + 'static,
    R: UdpHolePunchRuntime,
{
    type CollectPeerItem = UdpPunchTaskInfo;
    type TaskRet = ();

    async fn collect_peers_need_task(&self) -> Vec<Self::CollectPeerItem> {
        let my_nat_type = self.stun.get_stun_info().udp_nat_type;
        let my_nat_type: UdpNatType = NatType::try_from(my_nat_type)
            .unwrap_or(NatType::Unknown)
            .into();
        if !my_nat_type.is_sym() {
            self.sym_to_cone_client.clear_udp_array().await;
        }

        if my_nat_type.is_open() {
            return Vec::new();
        }

        self.blacklist.cleanup();

        let my_peer_id = self.peer_source.local_peer_id();
        let policy = self.peer_source.p2p_policy_flags();
        let candidates = self.peer_source.candidates().await;
        let peers_to_connect =
            collect_udp_punch_tasks(my_peer_id, my_nat_type, policy, candidates, |peer_id| {
                self.blacklist.contains(&peer_id)
            });
        for task in &peers_to_connect {
            tracing::info!(
                peer_id = task.dst_peer_id,
                peer_nat_type = ?task.dst_nat_type,
                ?my_nat_type,
                "found peer to do hole punching"
            );
        }

        peers_to_connect
    }

    async fn launch_task(
        &self,
        item: Self::CollectPeerItem,
    ) -> JoinHandle<Result<Self::TaskRet, Error>> {
        let data = self.clone();
        let disable_sym_hole_punching = data
            .peer_source
            .p2p_policy_flags()
            .disable_sym_hole_punching;
        let punch_method = item
            .my_nat_type
            .get_punch_hole_method(item.dst_nat_type, disable_sym_hole_punching);
        match punch_method {
            UdpPunchClientMethod::ConeToCone => tokio::spawn(data.cone_to_cone(item)),
            UdpPunchClientMethod::SymToCone => tokio::spawn(data.sym_punch(item, false)),
            UdpPunchClientMethod::EasySymToEasySym => tokio::spawn(data.sym_punch(item, true)),
            UdpPunchClientMethod::None => unreachable!(),
        }
    }

    async fn all_task_done(&self) {
        self.sym_to_cone_client.clear_udp_array().await;
    }

    fn loop_interval_ms(&self) -> u64 {
        5000
    }
}

pub struct UdpHolePunchConnector<P, S, T, R>
where
    P: UdpHolePunchPeerSource + 'static,
    S: UdpHolePunchRpcSource,
    T: UdpHolePunchTransportSink + 'static,
    R: UdpHolePunchRuntime,
{
    data: Arc<UdpHolePunchConnectorData<P, S, T, R>>,
    client: PeerTaskManager<Arc<UdpHolePunchConnectorData<P, S, T, R>>>,
}

impl<P, S, T, R> UdpHolePunchConnector<P, S, T, R>
where
    P: UdpHolePunchPeerSource + 'static,
    S: UdpHolePunchRpcSource,
    T: UdpHolePunchTransportSink + 'static,
    R: UdpHolePunchRuntime,
{
    pub fn new(
        peer_source: Arc<P>,
        rpc_source: Arc<S>,
        transport_sink: Arc<T>,
        runtime: Arc<R>,
        stun: Arc<dyn StunInfoProvider>,
        sym_punch_lock: UdpSymPunchLock,
        external_signal: Option<Arc<ExternalTaskSignal>>,
    ) -> Self {
        let data = Arc::new(UdpHolePunchConnectorData {
            peer_source,
            sym_to_cone_client: UdpSymToConePunchClient::new(
                runtime.clone(),
                rpc_source.clone(),
                stun.clone(),
            ),
            both_easy_sym_client: UdpBothEasySymPunchClient::new(
                runtime.clone(),
                rpc_source.clone(),
                stun.clone(),
            ),
            rpc_source,
            transport_sink,
            runtime,
            stun,
            sym_punch_lock,
            blacklist: ExpiringSet::default(),
        });
        Self {
            client: PeerTaskManager::new_with_external_signal(data.clone(), external_signal),
            data,
        }
    }

    pub fn run_as_client(&self) {
        self.client.start();
    }

    pub async fn stop(&self) {
        self.client.stop().await;
    }

    pub(crate) fn clear_blacklist(&self) {
        self.data.blacklist.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::UdpSymPunchLock;

    #[test]
    fn symmetric_punch_locks_are_scoped_per_instance() {
        let first = UdpSymPunchLock::default();
        let first_clone = first.clone();
        let second = UdpSymPunchLock::default();

        let _first_guard = first.try_lock().unwrap();
        assert!(first_clone.try_lock().is_err());
        assert!(second.try_lock().is_ok());
    }
}
