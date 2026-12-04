use rand::{RngExt, seq::IteratorRandom};
use std::{collections::HashSet, future::Future};
use url::Url;

/// 从 TXT 记录的空格分隔候选中均匀选择一个可解析的 URL。
pub fn resolve_txt(txt: &str) -> anyhow::Result<Url> {
    txt.split(' ')
        .filter_map(|value| Url::parse(value).ok())
        .choose(&mut rand::rng())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no valid URL found in TXT data {txt:?}; expected a space-separated URL list"
            )
        })
}

/// 用于选择 EasyTier 端点的 SRV 记录字段。
#[derive(Debug)]
pub struct SrvEndpoint {
    /// 记录的主机名。
    pub target: String,
    /// 目标端口。
    pub port: u16,
    /// EasyTier 兼容策略使用的选择权重。
    pub priority: u16,
}

/// 并发查询各传输的 SRV 记录，按 URL 和优先级去重后选择一个端点。
/// 沿用 EasyTier 的优先级加权规则。全部为零时等概率选择。
pub async fn resolve_srv<F, I>(
    domain: &str,
    protocols: &[impl AsRef<str>],
    lookup: impl Fn(String) -> F,
) -> anyhow::Result<Url>
where
    F: Future<Output = anyhow::Result<I>>,
    I: IntoIterator<Item = SrvEndpoint>,
{
    let lookups = protocols.iter().map(|protocol| {
        let protocol = protocol.as_ref();
        let result = lookup(format!("_easytier._{protocol}.{domain}"));
        async move { (protocol, result.await) }
    });
    let mut candidates = HashSet::new();
    for (protocol, records) in futures::future::join_all(lookups).await {
        let Ok(records) = records else { continue };
        collect_srv_records(domain, protocol, records, &mut candidates);
    }
    select_srv(candidates).ok_or_else(|| anyhow::anyhow!("no SRV endpoint found for {domain}"))
}

fn collect_srv_records(
    domain: &str,
    protocol: &str,
    records: impl IntoIterator<Item = SrvEndpoint>,
    candidates: &mut HashSet<(Url, u64)>,
) {
    for record in records {
        if record.port != 0
            && let Ok(url) = Url::parse(&format!("{protocol}://{}:{}", record.target, record.port))
        {
            candidates.insert((url, u64::from(record.priority)));
        } else {
            tracing::warn!(%protocol, %domain, "ignore invalid SRV endpoint record");
        }
    }
}

fn select_srv(candidates: HashSet<(Url, u64)>) -> Option<Url> {
    let total: u64 = candidates.iter().map(|(_, weight)| *weight).sum();
    let mut rng = rand::rng();
    if total == 0 {
        return candidates.into_iter().choose(&mut rng).map(|(url, _)| url);
    }
    let mut ticket = rng.random_range(0..total);
    candidates.into_iter().find_map(|(url, weight)| {
        if ticket < weight {
            Some(url)
        } else {
            ticket -= weight;
            None
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(port: u16, priority: u16) -> SrvEndpoint {
        SrvEndpoint {
            target: "host.".into(),
            port,
            priority,
        }
    }

    #[test]
    fn deduplicates_srv_url_and_priority_and_ignores_zero_ports() {
        let mut candidates = HashSet::new();
        collect_srv_records(
            "example",
            "tcp",
            [record(42, 10), record(42, 10), record(42, 20), record(0, 9)],
            &mut candidates,
        );
        let endpoint = Url::parse("tcp://host.:42").unwrap();
        assert_eq!(candidates, [(endpoint.clone(), 10), (endpoint, 20)].into());
    }

    #[test]
    fn selects_a_positive_weight_even_when_one_transport_fails() {
        let result = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(resolve_srv("example", &["tcp", "udp"], |name| async move {
                match name.as_str() {
                    "_easytier._tcp.example" => Ok([record(42, 0), record(43, 1)]),
                    "_easytier._udp.example" => anyhow::bail!("no UDP records"),
                    _ => panic!("unexpected SRV lookup {name}"),
                }
            }))
            .unwrap();
        assert_eq!(result.as_str(), "tcp://host.:43");
    }

    #[test]
    fn zero_priority_records_are_still_usable() {
        let url: Url = "tcp://host:11010".parse().unwrap();
        assert_eq!(select_srv([(url.clone(), 0)].into()).unwrap(), url);
    }
    #[test]
    fn txt_ignores_invalid_candidates() {
        assert_eq!(
            resolve_txt("bad tcp://host:80").unwrap().as_str(),
            "tcp://host:80"
        );
        assert!(resolve_txt("bad").is_err());
    }
}
