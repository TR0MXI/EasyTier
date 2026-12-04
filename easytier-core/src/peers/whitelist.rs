//! 节点上下文和外部网络管理器共享的中继网络白名单匹配规则。

pub(crate) fn check_network_in_relay_whitelist(
    relay_network_whitelist: &str,
    network_name: &str,
) -> Result<(), anyhow::Error> {
    if relay_network_whitelist
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|s| !s.is_empty())
        .map(wildmatch::WildMatch::new)
        .any(|whitelist| whitelist.matches(network_name))
    {
        Ok(())
    } else {
        Err(anyhow::anyhow!("network {} not in whitelist", network_name))
    }
}
