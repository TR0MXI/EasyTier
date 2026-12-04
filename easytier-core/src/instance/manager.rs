//! 进程级实例集合及其生命周期管理。

use std::{
    collections::{HashMap, hash_map::Entry},
    error::Error,
    fmt,
    hash::RandomState,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use uuid::Uuid;

#[cfg(any(test, feature = "web-client"))]
use crate::config::toml::ConfigLoader as _;
use crate::config::toml::TomlConfig;
use crate::foundation::shared_collector_map::SharedCollectorMap;
use crate::instance::{CoreInstance, CoreInstanceHost, CoreInstanceState};
use crate::process_runtime::CoreProcessRuntime;
#[cfg(feature = "web-client")]
use crate::{config::toml::ConfigSource, management::network_instance_running_info};
#[cfg(feature = "web-client")]
use easytier_proto::api::manage::NetworkInstanceRunningInfo;

/// 实例集合用于查找实例的稳定身份。
pub trait ManagedInstance: Send + Sync + 'static {
    /// 返回受管实例的 UUID。
    fn instance_id(&self) -> Uuid;
}

impl<H> ManagedInstance for CoreInstance<H>
where
    H: CoreInstanceHost,
{
    fn instance_id(&self) -> Uuid {
        self.instance_id()
    }
}

/// 由宿主构建完整实例记录的工厂接口。
pub trait InstanceFactory: Send + Sync + 'static {
    /// 工厂创建的实例类型。
    type Instance: ManagedInstance;
    /// 创建实例所需的宿主上下文。
    type CreateContext;
    /// 工厂创建失败时返回的错误。
    type Error;

    /// 使用给定上下文创建实例。
    fn create(
        &self,
        config: TomlConfig,
        context: Self::CreateContext,
    ) -> Result<Arc<Self::Instance>, Self::Error>;
}

/// 创建或注册实例时返回的错误。
#[derive(Debug)]
pub enum InstanceCreateError<E> {
    /// 底层工厂创建实例失败。
    Factory(E),
    /// 同一标识的实例已注册。
    AlreadyExists {
        /// 已被占用的实例标识。
        instance_id: Uuid,
    },
}

impl<E> fmt::Display for InstanceCreateError<E>
where
    E: fmt::Display,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Factory(error) => write!(formatter, "failed to create instance: {error:#}"),
            Self::AlreadyExists { instance_id } => {
                write!(formatter, "instance {instance_id} already exists")
            }
        }
    }
}

impl<E> Error for InstanceCreateError<E> where E: fmt::Debug + fmt::Display {}

/// 提供此工厂创建的实例共用的进程运行时。
pub trait ProcessRuntimeProvider: InstanceFactory {
    /// 取得多个实例共享的进程运行时。
    fn process_runtime(&self) -> Arc<CoreProcessRuntime>;
}

/// 配置文件的权限标志集合。
#[derive(Clone, Copy, Default)]
pub struct ConfigFilePermission(u8);

impl ConfigFilePermission {
    /// 配置文件只读。
    pub const READ_ONLY: u8 = 1 << 0;
    /// 禁止删除配置文件。
    pub const NO_DELETE: u8 = 1 << 1;

    /// 添加指定权限标志。
    pub fn with_flag(self, flag: u8) -> Self {
        Self(self.0 | flag)
    }

    /// 移除指定权限标志。
    pub fn remove_flag(self, flag: u8) -> Self {
        Self(self.0 & !flag)
    }

    /// 检查指定标志是否生效。
    pub fn has_flag(&self, flag: u8) -> bool {
        self.0 & flag != 0
    }
}

impl From<u8> for ConfigFilePermission {
    fn from(value: u8) -> Self {
        Self(value)
    }
}

impl From<u32> for ConfigFilePermission {
    fn from(value: u32) -> Self {
        Self(value as u8)
    }
}

impl From<ConfigFilePermission> for u8 {
    fn from(value: ConfigFilePermission) -> Self {
        value.0
    }
}

impl From<ConfigFilePermission> for u32 {
    fn from(value: ConfigFilePermission) -> Self {
        value.0 as u32
    }
}

impl fmt::Debug for ConfigFilePermission {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let access = if self.has_flag(Self::READ_ONLY) {
            "READ_ONLY"
        } else {
            "EDITABLE"
        };
        let deletion = if self.has_flag(Self::NO_DELETE) {
            "NO_DELETE"
        } else {
            "DELETABLE"
        };
        write!(formatter, "{access}|{deletion}")
    }
}

/// 配置文件的位置和允许的修改操作。
#[derive(Debug, Clone)]
pub struct ConfigFileControl {
    /// 配置文件路径。
    pub path: Option<PathBuf>,
    /// 该文件的权限标志。
    pub permission: ConfigFilePermission,
}

impl ConfigFileControl {
    /// 静态配置文件采用的控制策略。
    pub const STATIC_CONFIG: Self = Self {
        path: None,
        permission: ConfigFilePermission(
            ConfigFilePermission::READ_ONLY | ConfigFilePermission::NO_DELETE,
        ),
    };

    /// 记录配置文件路径和该文件的读写权限。
    pub fn new(path: Option<PathBuf>, permission: ConfigFilePermission) -> Self {
        Self { path, permission }
    }

    /// 判断配置是否只读。
    pub fn is_read_only(&self) -> bool {
        self.permission.has_flag(ConfigFilePermission::READ_ONLY)
    }

    /// 设置配置的只读标志。
    pub fn set_read_only(&mut self, read_only: bool) {
        self.permission = if read_only {
            self.permission.with_flag(ConfigFilePermission::READ_ONLY)
        } else {
            self.permission.remove_flag(ConfigFilePermission::READ_ONLY)
        };
    }

    /// 判断是否禁止删除配置。
    pub fn is_no_delete(&self) -> bool {
        self.permission.has_flag(ConfigFilePermission::NO_DELETE)
    }

    /// 设置配置的禁止删除标志。
    pub fn set_no_delete(&mut self, no_delete: bool) {
        self.permission = if no_delete {
            self.permission.with_flag(ConfigFilePermission::NO_DELETE)
        } else {
            self.permission.remove_flag(ConfigFilePermission::NO_DELETE)
        };
    }

    /// 判断调用方是否可以删除配置。
    pub fn is_deletable(&self) -> bool {
        !self.is_no_delete()
    }
}

/// 维持后台实例注册的守卫。
pub struct DaemonGuard {
    guard: Option<Arc<()>>,
    notifier: Arc<tokio::sync::Notify>,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        drop(self.guard.take());
        self.notifier.notify_one();
    }
}

struct ActiveStopGuard {
    active_stops: Arc<AtomicUsize>,
    notifier: Arc<tokio::sync::Notify>,
}

#[derive(Default)]
struct InstanceStateChanges {
    generation: AtomicUsize,
    notify: tokio::sync::Notify,
}

impl InstanceStateChanges {
    fn generation(&self) -> usize {
        self.generation.load(Ordering::Acquire)
    }

    fn mark_changed(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.notify.notify_waiters();
    }

    async fn wait_for_change(&self, generation: usize) -> usize {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            // 读取版本前先登记等待方。notify_waiters 不会保存许可，若先读版本再等待可能错过中间发生的变更。
            notified.as_mut().enable();
            let current = self.generation();
            if current != generation {
                return current;
            }
            notified.await;
        }
    }
}

impl Drop for ActiveStopGuard {
    fn drop(&mut self) {
        let previous = self.active_stops.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(previous > 0);
        self.notifier.notify_one();
    }
}

/// 管理进程内的实例记录、配置和生命周期操作。
pub struct InstanceManager<F: InstanceFactory> {
    factory: F,
    instances: Mutex<HashMap<Uuid, Arc<F::Instance>>>,
    config_controls: SharedCollectorMap<Uuid, ConfigFileControl, RandomState>,
    notifier: Arc<tokio::sync::Notify>,
    config_dir: Option<PathBuf>,
    daemon_guard: Arc<()>,
    mutation_lock: Arc<tokio::sync::Mutex<()>>,
    runtime_handle: Option<tokio::runtime::Handle>,
    active_stops: Arc<AtomicUsize>,
    instance_state_changes: Arc<InstanceStateChanges>,
}

impl<F: InstanceFactory> InstanceManager<F> {
    /// 使用给定工厂和可选的 Tokio 运行时管理实例。
    pub fn new(factory: F, runtime_handle: Option<tokio::runtime::Handle>) -> Self {
        Self {
            factory,
            instances: Mutex::new(HashMap::new()),
            config_controls: SharedCollectorMap::default(),
            notifier: Arc::new(tokio::sync::Notify::new()),
            config_dir: None,
            daemon_guard: Arc::new(()),
            mutation_lock: Arc::new(tokio::sync::Mutex::new(())),
            runtime_handle,
            active_stops: Arc::new(AtomicUsize::new(0)),
            instance_state_changes: Arc::new(InstanceStateChanges::default()),
        }
    }

    /// 关联实例的配置文件路径。
    pub fn with_config_path(mut self, config_dir: Option<PathBuf>) -> Self {
        self.config_dir = config_dir;
        self
    }

    /// 使用给定上下文创建实例。
    pub fn create(
        &self,
        config: TomlConfig,
        context: F::CreateContext,
    ) -> Result<Arc<F::Instance>, InstanceCreateError<F::Error>> {
        let instance = self
            .factory
            .create(config, context)
            .map_err(InstanceCreateError::Factory)?;
        let instance_id = instance.instance_id();
        let mut instances = self.instances.lock().expect("instance map lock poisoned");

        match instances.entry(instance_id) {
            Entry::Vacant(entry) => {
                entry.insert(instance.clone());
                Ok(instance)
            }
            Entry::Occupied(_) => Err(InstanceCreateError::AlreadyExists { instance_id }),
        }
    }

    pub(crate) fn get(&self, instance_id: Uuid) -> Option<Arc<F::Instance>> {
        self.instances
            .lock()
            .expect("instance map lock poisoned")
            .get(&instance_id)
            .cloned()
    }

    pub(crate) fn list(&self) -> Vec<Arc<F::Instance>> {
        self.instances
            .lock()
            .expect("instance map lock poisoned")
            .values()
            .cloned()
            .collect()
    }

    pub(crate) fn remove(&self, instance_id: Uuid) -> Option<Arc<F::Instance>> {
        self.instances
            .lock()
            .expect("instance map lock poisoned")
            .remove(&instance_id)
    }

    /// 读取配置文件控制信息。
    pub fn config_control(&self, instance_id: Uuid) -> Option<ConfigFileControl> {
        self.config_controls.pin().get(&instance_id).cloned()
    }

    /// 取得串行化配置修改的锁。
    pub fn mutation_lock(&self) -> Arc<tokio::sync::Mutex<()>> {
        self.mutation_lock.clone()
    }

    /// 获取配置文件所在目录。
    pub fn config_dir(&self) -> Option<&PathBuf> {
        self.config_dir.as_ref()
    }

    /// 注册实例的守护任务。
    pub fn register_daemon(&self) -> DaemonGuard {
        DaemonGuard {
            guard: Some(self.daemon_guard.clone()),
            notifier: self.notifier.clone(),
        }
    }

    pub(crate) fn instance_state_generation(&self) -> usize {
        self.instance_state_changes.generation()
    }

    pub(crate) async fn wait_for_instance_state_change(&self, generation: usize) -> usize {
        self.instance_state_changes
            .wait_for_change(generation)
            .await
    }
}

impl<F: ProcessRuntimeProvider> InstanceManager<F> {
    /// 取得多个实例共享的进程运行时。
    pub fn process_runtime(&self) -> Arc<CoreProcessRuntime> {
        self.factory.process_runtime()
    }
}

impl<F, H> InstanceManager<F>
where
    F: InstanceFactory<Instance = CoreInstance<H>, CreateContext = ()>,
    F::Error: fmt::Debug + fmt::Display + Send + Sync + 'static,
    H: CoreInstanceHost,
{
    /// 根据配置启动受管网络实例。
    pub fn run_network_instance(
        &self,
        config: TomlConfig,
        control: ConfigFileControl,
    ) -> anyhow::Result<Uuid> {
        let runtime = self
            .runtime_handle
            .clone()
            .or_else(|| tokio::runtime::Handle::try_current().ok())
            .ok_or_else(|| anyhow::anyhow!("tokio runtime not found, cannot start instance"))?;
        let instance = self.create(config, ()).map_err(anyhow::Error::new)?;
        let instance_id = instance.instance_id();
        self.config_controls.pin().insert(instance_id, control);
        let notifier = self.notifier.clone();
        let instance_state_changes = self.instance_state_changes.clone();
        runtime.spawn(async move {
            if let Err(error) = instance.start().await {
                tracing::error!(
                    error = %format_args!("{error:#}"),
                    %instance_id,
                    "instance failed to start"
                );
            }
            instance_state_changes.mark_changed();
            notifier.notify_one();
        });
        Ok(instance_id)
    }

    /// 删除指定的网络实例。
    pub async fn delete_network_instances(
        &self,
        instance_ids: impl IntoIterator<Item = Uuid>,
    ) -> anyhow::Result<Vec<Uuid>> {
        let runtime = self
            .runtime_handle
            .clone()
            .or_else(|| tokio::runtime::Handle::try_current().ok())
            .ok_or_else(|| anyhow::anyhow!("tokio runtime not found, cannot stop instance"))?;
        self.active_stops.fetch_add(1, Ordering::AcqRel);
        let active_stop = ActiveStopGuard {
            active_stops: self.active_stops.clone(),
            notifier: self.notifier.clone(),
        };
        let mut removed = Vec::new();
        for instance_id in instance_ids {
            self.config_controls.pin().remove(&instance_id);
            if let Some(instance) = self.remove(instance_id) {
                removed.push(instance);
            }
        }
        if removed.is_empty() {
            drop(active_stop);
            return Ok(self.instance_ids());
        }
        self.instance_state_changes.mark_changed();

        runtime
            .spawn(async move {
                let _active_stop = active_stop;
                for instance in removed {
                    instance.stop().await;
                }
            })
            .await
            .map_err(|error| anyhow::anyhow!("instance stop task failed: {error}"))?;
        Ok(self.instance_ids())
    }

    /// 保留指定实例并清理其余实例。
    pub async fn retain_network_instances(&self, retained: &[Uuid]) -> anyhow::Result<Vec<Uuid>> {
        let removed = self
            .list()
            .into_iter()
            .map(|instance| instance.instance_id())
            .filter(|instance_id| !retained.contains(instance_id))
            .collect::<Vec<_>>();
        self.delete_network_instances(removed).await
    }

    /// 列出已注册的实例标识。
    pub fn instance_ids(&self) -> Vec<Uuid> {
        self.list()
            .into_iter()
            .map(|instance| instance.instance_id())
            .collect()
    }

    /// 列出启动或运行失败的实例标识。
    pub fn failed_instance_ids(&self) -> Vec<Uuid> {
        self.list()
            .into_iter()
            .filter(|instance| {
                instance.state() == CoreInstanceState::Stopped
                    && instance
                        .latest_error()
                        .is_some_and(|error| !error.trim().is_empty())
            })
            .map(|instance| instance.instance_id())
            .collect()
    }

    /// 按 UUID 查找实例。
    pub fn instance(&self, instance_id: Uuid) -> Option<Arc<CoreInstance<H>>> {
        self.get(instance_id)
    }

    /// 获取受管实例集合。
    pub fn instances(&self) -> Vec<Arc<CoreInstance<H>>> {
        self.list()
    }

    /// 向指定实例移交 TUN 文件描述符。
    pub fn attach_tun_fd(&self, instance_id: Uuid, fd: i32) -> anyhow::Result<()> {
        self.get(instance_id)
            .ok_or_else(|| anyhow::anyhow!("instance {instance_id} not found"))?
            .attach_tun_fd(fd)
    }

    /// 获取实例数据面使用的执行器句柄。
    pub fn data_plane_runtime_handle(&self, instance_id: &Uuid) -> Option<tokio::runtime::Handle> {
        self.instance(*instance_id)?
            .runtime_handle()
            .or_else(|| self.runtime_handle.clone())
            .or_else(|| tokio::runtime::Handle::try_current().ok())
    }

    /// 等待受管实例结束。
    pub async fn wait(&self) {
        loop {
            let instance_running = self
                .list()
                .iter()
                .any(|instance| instance.state() != crate::instance::CoreInstanceState::Stopped);
            let daemon_running = Arc::strong_count(&self.daemon_guard) > 1;
            let instance_stopping = self.active_stops.load(Ordering::Acquire) != 0;
            if !instance_running && !instance_stopping && !daemon_running {
                return;
            }
            self.notifier.notified().await;
        }
    }

    /// 读取实例配置。
    #[cfg(feature = "web-client")]
    pub fn config(&self, instance_id: Uuid) -> Option<TomlConfig> {
        self.get(instance_id)
            .and_then(|instance| instance.toml_config())
    }

    /// 查询实例的配置来源。
    #[cfg(feature = "web-client")]
    pub fn config_source(&self, instance_id: Uuid) -> Option<ConfigSource> {
        self.config(instance_id)
            .map(|config| config.get_network_config_source())
    }

    /// 取得指定实例的网络运行信息。
    #[cfg(feature = "web-client")]
    pub async fn network_info(&self, instance_id: Uuid) -> Option<NetworkInstanceRunningInfo> {
        let instance = self.get(instance_id)?;
        network_instance_running_info(instance.as_ref()).await.ok()
    }

    /// 异步汇总实例的网络运行信息。
    #[cfg(feature = "web-client")]
    pub async fn collect_network_infos(
        &self,
    ) -> anyhow::Result<std::collections::BTreeMap<Uuid, NetworkInstanceRunningInfo>> {
        let mut result = std::collections::BTreeMap::new();
        for instance in self.list() {
            result.insert(
                instance.instance_id(),
                network_instance_running_info(instance.as_ref()).await?,
            );
        }
        Ok(result)
    }

    /// 同步汇总实例的网络运行信息。
    #[cfg(feature = "web-client")]
    pub fn collect_network_infos_sync(
        &self,
    ) -> anyhow::Result<std::collections::BTreeMap<Uuid, NetworkInstanceRunningInfo>> {
        self.runtime_handle
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("InstanceManager runtime handle is unavailable"))?
            .block_on(self.collect_network_infos())
    }

    /// 取得指定实例的数据面会话。
    #[cfg(feature = "proxy-smoltcp-stack")]
    pub fn data_plane_session(
        &self,
        instance_id: &Uuid,
    ) -> Option<Arc<crate::gateway::DataPlaneSession<H>>> {
        self.instance(*instance_id)
            .map(|instance| instance.data_plane_session())
    }

    /// 通过指定实例发起 TCP 连接。
    #[cfg(feature = "proxy-smoltcp-stack")]
    pub async fn data_plane_tcp_connect(
        &self,
        instance_id: &Uuid,
        dst_addr: std::net::SocketAddr,
        timeout: std::time::Duration,
    ) -> anyhow::Result<crate::gateway::DataPlaneTcpStream> {
        Ok(self
            .instance(*instance_id)
            .ok_or_else(|| anyhow::anyhow!("instance {instance_id} not found"))?
            .data_plane_tcp_connect(dst_addr, timeout)
            .await?)
    }

    /// 在指定实例上绑定 TCP 监听器。
    #[cfg(feature = "proxy-smoltcp-stack")]
    pub async fn data_plane_tcp_bind(
        &self,
        instance_id: &Uuid,
        local_port: u16,
        timeout: std::time::Duration,
    ) -> anyhow::Result<crate::gateway::DataPlaneTcpListener> {
        Ok(self
            .instance(*instance_id)
            .ok_or_else(|| anyhow::anyhow!("instance {instance_id} not found"))?
            .data_plane_tcp_bind(local_port, timeout)
            .await?)
    }

    /// 在指定实例上绑定 UDP 套接字。
    #[cfg(feature = "proxy-smoltcp-stack")]
    pub async fn data_plane_udp_bind(
        &self,
        instance_id: &Uuid,
        local_port: u16,
        timeout: std::time::Duration,
    ) -> anyhow::Result<crate::gateway::DataPlaneUdpSocket> {
        Ok(self
            .instance(*instance_id)
            .ok_or_else(|| anyhow::anyhow!("instance {instance_id} not found"))?
            .data_plane_udp_bind(local_port, timeout)
            .await?)
    }
}

#[cfg(test)]
mod instance_state_change_tests {
    use super::InstanceStateChanges;
    use std::{sync::Arc, time::Duration};

    #[tokio::test]
    async fn state_change_wait_observes_existing_and_future_changes() {
        let changes = Arc::new(InstanceStateChanges::default());

        let observed = changes.generation();
        changes.mark_changed();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), changes.wait_for_change(observed))
                .await
                .expect("an existing change must not be lost"),
            1
        );

        let observed = changes.generation();
        let waiter_changes = changes.clone();
        let waiter = tokio::spawn(async move { waiter_changes.wait_for_change(observed).await });
        tokio::task::yield_now().await;
        changes.mark_changed();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), waiter)
                .await
                .expect("a future change must wake the waiter")
                .unwrap(),
            2
        );
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        thread,
    };

    use super::*;
    struct TestFactory {
        drops: Arc<AtomicUsize>,
    }

    #[derive(Debug)]
    struct TestInstance {
        id: Uuid,
        drops: Arc<AtomicUsize>,
    }

    impl ManagedInstance for TestInstance {
        fn instance_id(&self) -> Uuid {
            self.id
        }
    }

    impl Drop for TestInstance {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl InstanceFactory for TestFactory {
        type Instance = TestInstance;
        type CreateContext = ();
        type Error = std::convert::Infallible;

        fn create(
            &self,
            config: TomlConfig,
            (): Self::CreateContext,
        ) -> Result<Arc<Self::Instance>, Self::Error> {
            Ok(Arc::new(TestInstance {
                id: config.get_id(),
                drops: self.drops.clone(),
            }))
        }
    }

    fn manager() -> (Arc<InstanceManager<TestFactory>>, Arc<AtomicUsize>) {
        let drops = Arc::new(AtomicUsize::new(0));
        (
            Arc::new(InstanceManager::new(
                TestFactory {
                    drops: drops.clone(),
                },
                None,
            )),
            drops,
        )
    }

    fn config(instance_id: Uuid) -> TomlConfig {
        let config = TomlConfig::default();
        config.set_id(instance_id);
        config
    }

    #[test]
    fn duplicate_create_drops_losing_complete_record() {
        let (manager, drops) = manager();
        let instance_id = Uuid::new_v4();
        let first = manager.create(config(instance_id), ()).unwrap();
        let error = manager.create(config(instance_id), ()).unwrap_err();

        assert!(matches!(
            error,
            InstanceCreateError::AlreadyExists {
                instance_id: duplicate
            } if duplicate == instance_id
        ));
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(Arc::ptr_eq(&first, &manager.get(instance_id).unwrap()));
    }

    #[test]
    fn concurrent_duplicate_create_registers_exactly_one_instance() {
        let (manager, drops) = manager();
        let instance_id = Uuid::new_v4();
        let workers = (0..2)
            .map(|_| {
                let manager = manager.clone();
                thread::spawn(move || manager.create(config(instance_id), ()))
            })
            .collect::<Vec<_>>();
        let results = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect::<Vec<_>>();

        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(results.iter().filter(|result| result.is_err()).count(), 1);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert_eq!(manager.list().len(), 1);
    }

    #[test]
    fn list_is_an_arc_snapshot_and_remove_returns_exact_stored_value() {
        let (manager, drops) = manager();
        let first_id = Uuid::new_v4();
        let second_id = Uuid::new_v4();
        let first = manager.create(config(first_id), ()).unwrap();
        let second = manager.create(config(second_id), ()).unwrap();

        let snapshot = manager.list();
        let removed = manager.remove(first_id).unwrap();

        assert!(Arc::ptr_eq(&first, &removed));
        assert!(snapshot.iter().any(|item| Arc::ptr_eq(item, &removed)));
        assert!(manager.get(first_id).is_none());
        assert!(Arc::ptr_eq(&second, &manager.get(second_id).unwrap()));
        drop(removed);
        drop(first);
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        drop(snapshot);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }
}
