use crate::{
    foundation::time::Duration,
    host::dns::{DnsQuery, DnsResolver},
    socket::{IpVersion, SocketContext},
    tunnel::TunnelError,
};
use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
};
use tokio::task::JoinSet;
use url::Url;

/// 错峰并发竞速（Happy Eyeballs / 对冲探测）：按 `stagger` 依次派发候选任务，
/// 任一候选失败立即补发下一个，首个成功时优雅终止其余并发任务并返回结果。
pub(crate) async fn race_staggered<I, T, E, F, Fut, OnErr>(
    items: impl IntoIterator<Item = I>,
    stagger: Duration,
    max_in_flight: Option<usize>,
    mut make_fut: F,
    mut on_error: OnErr,
) -> Result<T, Option<E>>
where
    T: Send + 'static,
    E: Send + 'static,
    F: FnMut(I) -> Fut,
    Fut: Future<Output = Result<T, E>> + Send + 'static,
    OnErr: FnMut(&E),
{
    let max_in_flight = max_in_flight.map(|limit| limit.max(1));
    let mut iter = items.into_iter();
    let mut tasks: JoinSet<Result<T, E>> = JoinSet::new();
    let mut last_error: Option<E> = None;

    if let Some(first) = iter.next() {
        tasks.spawn(make_fut(first));
    }
    let mut next_item = iter.next();

    while !tasks.is_empty() || next_item.is_some() {
        let can_spawn_more =
            next_item.is_some() && max_in_flight.is_none_or(|limit| tasks.len() < limit);
        if can_spawn_more {
            tokio::select! {
                res = tasks.join_next(), if !tasks.is_empty() => {
                    match res {
                        Some(Ok(Ok(value))) => {
                            tasks.shutdown().await;
                            return Ok(value);
                        }
                        Some(Ok(Err(err))) => {
                            on_error(&err);
                            last_error = Some(err);
                            if let Some(item) = next_item.take() {
                                tasks.spawn(make_fut(item));
                                next_item = iter.next();
                            }
                        }
                        Some(Err(_)) | None => {
                            if let Some(item) = next_item.take() {
                                tasks.spawn(make_fut(item));
                                next_item = iter.next();
                            }
                        }
                    }
                }
                _ = crate::foundation::time::sleep(stagger) => {
                    if let Some(item) = next_item.take() {
                        tasks.spawn(make_fut(item));
                        next_item = iter.next();
                    }
                }
            }
        } else if let Some(res) = tasks.join_next().await {
            match res {
                Ok(Ok(value)) => {
                    tasks.shutdown().await;
                    return Ok(value);
                }
                Ok(Err(err)) => {
                    on_error(&err);
                    last_error = Some(err);
                    if next_item.is_some()
                        && max_in_flight.is_none_or(|limit| tasks.len() < limit)
                        && let Some(item) = next_item.take()
                    {
                        tasks.spawn(make_fut(item));
                        next_item = iter.next();
                    }
                }
                Err(_join_err) => {
                    if next_item.is_some()
                        && max_in_flight.is_none_or(|limit| tasks.len() < limit)
                        && let Some(item) = next_item.take()
                    {
                        tasks.spawn(make_fut(item));
                        next_item = iter.next();
                    }
                }
            }
        }
    }

    Err(last_error)
}

pub(crate) async fn resolve_url_addrs(
    url: &Url,
    default_port: u16,
    context: SocketContext,
    dns: &dyn DnsResolver,
) -> anyhow::Result<Vec<SocketAddr>> {
    let ip_version = context.ip_version;
    let host = url
        .host()
        .ok_or_else(|| anyhow::anyhow!("URL has no host: {url}"))?;
    let port = url.port().unwrap_or(default_port);
    let addrs = match host {
        url::Host::Ipv4(addr) => vec![SocketAddr::new(IpAddr::V4(addr), port)],
        url::Host::Ipv6(addr) => vec![SocketAddr::new(IpAddr::V6(addr), port)],
        url::Host::Domain(host) => {
            let ips = if let Ok(ip) = host.parse::<IpAddr>() {
                vec![ip]
            } else {
                dns.resolve(DnsQuery::new(host, context)).await?
            };
            ips.into_iter()
                .map(|addr| SocketAddr::new(addr, port))
                .collect()
        }
    };
    let addrs = addrs
        .into_iter()
        .filter(|addr| match ip_version {
            IpVersion::V4 => addr.is_ipv4(),
            IpVersion::V6 => addr.is_ipv6(),
            IpVersion::Both => true,
        })
        .collect::<Vec<_>>();
    if addrs.is_empty() {
        return Err(TunnelError::NoDnsRecordFound(ip_version).into());
    }
    Ok(addrs)
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn race_staggered_respects_stagger_cap_and_cancels_losers() {
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(AtomicUsize::new(0));
        let errors = Arc::new(AtomicUsize::new(0));

        struct ActiveGuard(Arc<AtomicUsize>);
        impl Drop for ActiveGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }

        let result = race_staggered(
            0..4usize,
            Duration::from_millis(50),
            Some(2),
            |idx| {
                let active = active.clone();
                let max_active = max_active.clone();
                let started = started.clone();
                async move {
                    started.fetch_add(1, Ordering::SeqCst);
                    let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                    max_active.fetch_max(cur, Ordering::SeqCst);
                    let _guard = ActiveGuard(active);
                    match idx {
                        // 第一个候选立即失败，应立刻补发第二个候选而不等待 stagger。
                        0 => Err::<usize, &'static str>("fast fail"),
                        // 第二个候选挂起，第三个候选在 50ms 后启动并迅速成功。
                        1 => std::future::pending().await,
                        2 => {
                            crate::foundation::time::sleep(Duration::from_millis(10)).await;
                            Ok(2)
                        }
                        _ => std::future::pending().await,
                    }
                }
            },
            |_| {
                errors.fetch_add(1, Ordering::SeqCst);
            },
        )
        .await;

        assert_eq!(result, Ok(2));
        assert_eq!(errors.load(Ordering::SeqCst), 1);
        assert_eq!(started.load(Ordering::SeqCst), 3);
        assert!(max_active.load(Ordering::SeqCst) <= 2);
        assert_eq!(active.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn race_staggered_returns_last_error_when_all_fail() {
        let result = race_staggered(
            [1u8, 2, 3],
            Duration::from_millis(10),
            None,
            |idx| async move { Err::<(), u8>(idx) },
            |_| {},
        )
        .await;
        assert_eq!(result, Err(Some(3)));
    }
}
