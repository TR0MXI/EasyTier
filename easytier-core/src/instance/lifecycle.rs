//! 串行协调实例的启动和停止。每个服务持有自己的资源，实例负责启动顺序、取消和整体清理。

use std::sync::{Arc, Weak};

use super::{CoreInstance, CoreInstanceHost, CoreInstanceState, InstanceError};

struct RecoveryGuard<F>
where
    F: FnOnce(),
{
    recovery: Option<F>,
}

impl<F> RecoveryGuard<F>
where
    F: FnOnce(),
{
    fn new(recovery: F) -> Self {
        Self {
            recovery: Some(recovery),
        }
    }

    fn disarm(&mut self) {
        self.recovery.take();
    }
}

impl<F> Drop for RecoveryGuard<F>
where
    F: FnOnce(),
{
    fn drop(&mut self) {
        if let Some(recovery) = self.recovery.take() {
            recovery();
        }
    }
}

impl<H> CoreInstance<H>
where
    H: CoreInstanceHost,
{
    fn recovery_guard(self: &Arc<Self>) -> RecoveryGuard<impl FnOnce() + Send + use<H>> {
        let weak: Weak<Self> = Arc::downgrade(self);
        RecoveryGuard::new(move || {
            if let Some(instance) = weak.upgrade() {
                tokio::spawn(async move {
                    instance.stop().await;
                });
            }
        })
    }

    async fn start_components(&self) -> Result<(), InstanceError> {
        self.public_ipv6_provider
            .validate_before_start()
            .await
            .map_err(InstanceError::ConfigInvalid)?;
        self.peer_manager
            .get_route()
            .set_route_cost_fn(self.peer_center.get_cost_calculator())
            .await;

        self.connectivity
            .start_listener()
            .await
            .map_err(InstanceError::ListenerBindFailed)?;
        let packet_receiver = self.packet_receiver.lock().await.take().ok_or_else(|| {
            InstanceError::HostPrepareFailed(anyhow::anyhow!(
                "packet egress is one-shot and already started"
            ))
        })?;
        self.packet_egress
            .start(packet_receiver)
            .await
            .map_err(InstanceError::HostPrepareFailed)?;
        self.peer_manager
            .run()
            .await
            .map_err(|error| InstanceError::PeerStartFailed(anyhow::Error::from(error)))?;
        self.connectivity.start_dialers();
        self.public_ipv6_provider.start().await;

        let dhcp_host = self
            .instance_runtime
            .prepare(self.packet_plane())
            .await
            .map_err(InstanceError::HostPrepareFailed)?;
        self.gateway
            .dhcp
            .start(dhcp_host, &self.runtime_config, &self.peer_manager)
            .await
            .map_err(InstanceError::HostPrepareFailed)?;
        self.gateway
            .start_proxies(&self.runtime_config, self.instance_runtime.as_ref())
            .await
            .map_err(InstanceError::HostPrepareFailed)?;
        self.connectivity
            .start_udp_hole_punch()
            .await
            .map_err(InstanceError::PeerStartFailed)?;
        self.peer_center.init().await;
        self.gateway
            .start_gateways(&self.peer_manager, &self.runtime_config)
            .await
            .map_err(InstanceError::HostPrepareFailed)?;
        Ok(())
    }

    async fn stop_components(&self) {
        if !self.peer_manager.withdraw_routes_before_stop().await {
            tracing::warn!(
                instance = %self.instance_name,
                "not every direct route session acknowledged the shutdown withdrawal"
            );
        }

        self.gateway.vpn_portal.stop().await;
        self.public_ipv6_provider.stop().await;
        self.gateway.stop_address_services().await;
        self.connectivity.stop_listening().await;
        self.gateway.stop_forwarding().await;
        self.connectivity.stop_dialers().await;
        self.peer_center.stop().await;

        // 宿主数据包任务仍可调用数据面，清理节点管理器资源前先停止这些任务。
        self.instance_runtime.shutdown().await;
        self.peer_manager.clear_resources().await;
        self.packet_egress.stop().await;
    }

    /// 返回宿主为实例提供的可选执行器。
    pub(crate) fn runtime_handle(&self) -> Option<tokio::runtime::Handle> {
        self.instance_runtime.runtime_handle()
    }

    /// 按服务依赖顺序启动完整实例。
    pub async fn start(self: &Arc<Self>) -> Result<(), InstanceError> {
        if let Some(runtime) = self.runtime_handle() {
            let instance = self.clone();
            return tokio_util::task::AbortOnDropHandle::new(
                runtime.spawn(async move { instance.start_on_runtime().await }),
            )
            .await
            .map_err(|source| InstanceError::RuntimeTaskFailed {
                operation: "start",
                source,
            })?;
        }
        self.start_on_runtime().await
    }

    async fn start_on_runtime(self: &Arc<Self>) -> Result<(), InstanceError> {
        let _operation = self.operation.lock().await;
        let state = self.state();
        if state != CoreInstanceState::Created {
            return Err(InstanceError::InvalidState {
                operation: "start",
                state,
            });
        }

        self.latest_error.write().take();
        self.set_state(CoreInstanceState::Starting);
        let mut recovery = self.recovery_guard();
        let result = tokio::select! {
            _ = self.cancel.cancelled() => {
                Err(InstanceError::Cancelled { operation: "start" })
            }
            result = self.start_components() => result,
        };
        let result = match result {
            Ok(()) => {
                self.set_state(CoreInstanceState::Running);
                if self.cancel.is_cancelled() {
                    Err(InstanceError::Cancelled { operation: "start" })
                } else {
                    Ok(())
                }
            }
            Err(error) => Err(error),
        };

        if let Err(error) = result {
            self.latest_error.write().replace(format!("{error:#}"));
            self.cancel.cancel();
            self.set_state(CoreInstanceState::Stopping);
            self.stop_components().await;
            self.set_state(CoreInstanceState::Stopped);
            recovery.disarm();
            return Err(error);
        }

        recovery.disarm();
        Ok(())
    }

    /// 停止实例服务并等待资源回收。
    pub async fn stop(self: &Arc<Self>) {
        self.cancel.cancel();
        if let Some(runtime) = self.runtime_handle() {
            let instance = self.clone();
            // 即使清理操作在首次轮询前被取消，也要确保资源能被释放。普通 JoinHandle 析构时会分离任务。
            runtime
                .spawn(async move { instance.stop_on_runtime().await })
                .await
                .expect("instance stop task failed");
        } else {
            self.stop_on_runtime().await;
        }
    }

    async fn stop_on_runtime(self: &Arc<Self>) {
        self.cancel.cancel();
        let mut recovery = self.recovery_guard();
        let _operation = self.operation.lock().await;
        if self.state() == CoreInstanceState::Stopped {
            recovery.disarm();
            return;
        }

        self.set_state(CoreInstanceState::Stopping);
        self.stop_components().await;
        self.set_state(CoreInstanceState::Stopped);
        recovery.disarm();
    }
}
