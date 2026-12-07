pub mod local_dns;
pub mod routing;
pub mod socket_protector;
pub mod state;
pub mod tun_watcher;

use easytier::instance::factory::{NativeInstanceManager, native_instance_manager_with_runtime};
use std::sync::{
    Arc, LazyLock,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use tokio::runtime::{Builder, Runtime};

static ASYNC_RUNTIME_READY: AtomicBool = AtomicBool::new(false);
static INSTANCE_MANAGER_READY: AtomicBool = AtomicBool::new(false);

/// Compact Tokio runtime for HarmonyOS control-plane tasks (event watchers,
/// local authoritative DNS, web-client, and N-API bridge calls).
/// Instance data planes run on their own upstream `NativeInstanceExecutor`s, so
/// a single worker thread with a 512 KiB stack is sufficient here.
pub static ASYNC_RUNTIME: LazyLock<Runtime> = LazyLock::new(|| {
    let rt = Builder::new_multi_thread()
        .worker_threads(1)
        .max_blocking_threads(4)
        .thread_keep_alive(Duration::from_secs(10))
        .thread_stack_size(512 * 1024)
        .thread_name("et-core-rt")
        .enable_all()
        .build()
        .expect("tokio runtime for easytier-ohrs");
    ASYNC_RUNTIME_READY.store(true, Ordering::Release);
    rt
});

/// Process-wide EasyTier instance manager backed by the upstream native factory.
pub static INSTANCE_MANAGER: LazyLock<Arc<NativeInstanceManager>> = LazyLock::new(|| {
    let manager = Arc::new(native_instance_manager_with_runtime(
        ASYNC_RUNTIME.handle().clone(),
    ));
    INSTANCE_MANAGER_READY.store(true, Ordering::Release);
    manager
});

/// Flushes jemalloc thread caches on the calling thread, the control-plane
/// Tokio worker, and any active instance data-plane executors on OHOS.
pub fn flush_runtime_allocators() {
    #[cfg(target_env = "ohos")]
    {
        unsafe extern "C" {
            fn mallopt(param: i32, value: i32) -> i32;
        }
        let flush_here = || unsafe {
            let _ = mallopt(-1003, 0);
            let _ = mallopt(-1004, 103);
            let _ = mallopt(-1002, 0);
        };
        flush_here();
        if ASYNC_RUNTIME_READY.load(Ordering::Acquire) {
            ASYNC_RUNTIME.spawn(async move {
                flush_here();
            });
        }
        if INSTANCE_MANAGER_READY.load(Ordering::Acquire) {
            for id in INSTANCE_MANAGER.instance_ids() {
                if let Some(handle) = INSTANCE_MANAGER.data_plane_runtime_handle(&id) {
                    let probes = handle.metrics().num_workers().clamp(1, 4);
                    for _ in 0..probes {
                        handle.spawn(async move {
                            flush_here();
                        });
                    }
                }
            }
        }
    }
}
