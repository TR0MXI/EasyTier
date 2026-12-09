use std::{
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use arc_swap::ArcSwap;

use crate::config::{ProxyNetworkConfig, checked_ipv4_cidr};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProxyCidrRule {
    pub cidr: cidr::Ipv4Cidr,
    pub mapped_cidr: Option<cidr::Ipv4Cidr>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProxyCidrSnapshot {
    pub rules: Vec<ProxyCidrRule>,
}

impl ProxyCidrSnapshot {
    pub fn from_proxy_networks(networks: &[ProxyNetworkConfig]) -> Self {
        Self {
            rules: networks.iter().filter_map(proxy_cidr_rule).collect(),
        }
    }
}

fn proxy_cidr_rule(config: &ProxyNetworkConfig) -> Option<ProxyCidrRule> {
    Some(ProxyCidrRule {
        cidr: checked_ipv4_cidr(config.real)?,
        mapped_cidr: config.mapped.and_then(checked_ipv4_cidr),
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ProxyCidrEntry {
    mapped_network_bits: u32,
    mapped_mask_bits: u32,
    real_network_bits: u32,
    is_identity: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ProxyPeerRoutingContext {
    pub(crate) virtual_ipv4: Option<Ipv4Addr>,
    pub(crate) enable_exit_node: bool,
    pub(crate) no_tun: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ResolvedPeerDestination {
    pub(crate) real_dst: Ipv4Addr,
    pub(crate) is_local_no_tun: bool,
}

#[derive(Debug)]
pub struct ProxyCidrTable {
    entries: ArcSwap<Vec<ProxyCidrEntry>>,
    empty: AtomicBool,
}

impl Default for ProxyCidrTable {
    fn default() -> Self {
        Self {
            entries: ArcSwap::default(),
            empty: AtomicBool::new(true),
        }
    }
}

impl ProxyCidrTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_snapshot(snapshot: ProxyCidrSnapshot) -> Self {
        let table = Self::new();
        table.update_snapshot(snapshot);
        table
    }

    pub fn update_snapshot(&self, snapshot: ProxyCidrSnapshot) {
        let entries: Vec<ProxyCidrEntry> = snapshot
            .rules
            .into_iter()
            .map(|rule| {
                let mapped_cidr = rule.mapped_cidr.unwrap_or(rule.cidr);
                ProxyCidrEntry {
                    mapped_network_bits: mapped_cidr.first_address().to_bits(),
                    mapped_mask_bits: mapped_cidr.mask().to_bits(),
                    real_network_bits: rule.cidr.first_address().to_bits(),
                    is_identity: mapped_cidr == rule.cidr,
                }
            })
            .collect();
        let is_empty = entries.is_empty();
        self.entries.store(Arc::new(entries));
        self.empty.store(is_empty, Ordering::Release);
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.empty.load(Ordering::Relaxed)
    }

    #[inline]
    pub(crate) fn can_proxy(&self, ctx: ProxyPeerRoutingContext) -> bool {
        !self.is_empty() || ctx.enable_exit_node || ctx.no_tun
    }

    #[inline]
    pub(crate) fn resolve_peer_dst(
        &self,
        dst: Ipv4Addr,
        is_exit_node: bool,
        ctx: ProxyPeerRoutingContext,
    ) -> Option<ResolvedPeerDestination> {
        let mapped = self.lookup_v4(dst);
        let is_local_no_tun = ctx.no_tun && Some(dst) == ctx.virtual_ipv4;
        let allow_exit_node = ctx.enable_exit_node && is_exit_node;
        if mapped.is_none() && !allow_exit_node && !is_local_no_tun {
            return None;
        }
        Some(ResolvedPeerDestination {
            real_dst: mapped.unwrap_or(dst),
            is_local_no_tun,
        })
    }

    #[inline]
    pub fn lookup_v4(&self, ipv4: Ipv4Addr) -> Option<Ipv4Addr> {
        if self.empty.load(Ordering::Relaxed) {
            return None;
        }
        let entries = self.entries.load();
        let bits = ipv4.to_bits();
        for entry in entries.iter() {
            if let Some(mapped) = entry.lookup_v4_bits(bits, ipv4) {
                return Some(mapped);
            }
        }
        None
    }
}

impl ProxyCidrEntry {
    #[inline]
    fn lookup_v4_bits(&self, bits: u32, ipv4: Ipv4Addr) -> Option<Ipv4Addr> {
        if (bits & self.mapped_mask_bits) != self.mapped_network_bits {
            return None;
        }

        if self.is_identity {
            return Some(ipv4);
        }

        let converted_ip = (bits & !self.mapped_mask_bits) | self.real_network_bits;
        Some(Ipv4Addr::from(converted_ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_returns_original_ip_for_unmapped_cidr() {
        let table = ProxyCidrTable::from_snapshot(ProxyCidrSnapshot {
            rules: vec![ProxyCidrRule {
                cidr: "127.0.0.0/24".parse().unwrap(),
                mapped_cidr: None,
            }],
        });

        assert_eq!(
            table.lookup_v4("127.0.0.42".parse().unwrap()),
            Some("127.0.0.42".parse().unwrap())
        );
        assert_eq!(table.lookup_v4("127.0.1.42".parse().unwrap()), None);
    }

    #[test]
    fn lookup_converts_mapped_cidr_to_real_cidr() {
        let table = ProxyCidrTable::from_snapshot(ProxyCidrSnapshot {
            rules: vec![ProxyCidrRule {
                cidr: "127.0.0.0/24".parse().unwrap(),
                mapped_cidr: Some("10.10.10.0/24".parse().unwrap()),
            }],
        });

        assert_eq!(
            table.lookup_v4("10.10.10.42".parse().unwrap()),
            Some("127.0.0.42".parse().unwrap())
        );
    }

    #[test]
    fn snapshot_normalizes_proxy_network_config() {
        let snapshot = ProxyCidrSnapshot::from_proxy_networks(&[ProxyNetworkConfig {
            real: "192.0.2.0/24".parse().unwrap(),
            mapped: Some("198.51.100.0/24".parse().unwrap()),
        }]);
        let table = ProxyCidrTable::from_snapshot(snapshot);

        assert_eq!(
            table.lookup_v4("198.51.100.42".parse().unwrap()),
            Some("192.0.2.42".parse().unwrap())
        );
    }

    #[test]
    fn resolve_peer_dst_covers_cidr_exit_node_and_local_no_tun() {
        let mapped = ProxyCidrTable::from_snapshot(ProxyCidrSnapshot {
            rules: vec![ProxyCidrRule {
                cidr: "192.0.2.0/24".parse().unwrap(),
                mapped_cidr: Some("10.10.10.0/24".parse().unwrap()),
            }],
        });
        let empty = ProxyCidrTable::new();
        let (vip, ext, real) = (
            Ipv4Addr::new(10, 10, 10, 5),
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(192, 0, 2, 5),
        );
        let ctx = |enable_exit_node, no_tun| ProxyPeerRoutingContext {
            virtual_ipv4: Some(vip),
            enable_exit_node,
            no_tun,
        };
        let dst = |real_dst, is_local_no_tun| ResolvedPeerDestination {
            real_dst,
            is_local_no_tun,
        };

        assert!(!empty.can_proxy(ctx(false, false)));
        assert!(mapped.can_proxy(ctx(false, false)));
        for (table, ip, exit_hdr, c, expected) in [
            (
                &mapped,
                vip,
                false,
                ctx(false, false),
                Some(dst(real, false)),
            ),
            (&mapped, vip, false, ctx(false, true), Some(dst(real, true))),
            (&empty, vip, false, ctx(false, true), Some(dst(vip, true))),
            (&empty, ext, true, ctx(false, false), None),
            (&empty, ext, false, ctx(true, false), None),
            (&empty, ext, true, ctx(true, false), Some(dst(ext, false))),
        ] {
            assert_eq!(table.resolve_peer_dst(ip, exit_hdr, c), expected);
        }
    }
}
