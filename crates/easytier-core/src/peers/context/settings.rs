use super::*;

/// 每次读取当前已发布的配置，并合并 STUN、IPv6 租约和中继偏好。
pub(crate) struct PeerSettings {
    pub(super) config: CoreRuntimeConfigStore,
    pub(super) avoid_relay_data_preference: AtomicBool,
    pub(super) stun_info_source: Option<Arc<dyn PeerStunInfoSource>>,
    pub(super) public_ipv6_state: Arc<dyn PeerPublicIpv6State>,
}

impl PeerSettings {
    pub(crate) fn max_direct_conns_per_peer_in_foreign_network(&self) -> usize {
        self.config
            .with_snapshot(|snapshot| snapshot.peer.max_direct_conns_per_peer_in_foreign_network)
    }

    pub(crate) fn network_identity(&self) -> NetworkIdentity {
        self.snapshot().runtime.network_identity.clone()
    }

    pub(crate) fn flags(&self) -> Flags {
        self.snapshot().flags.clone()
    }

    pub(crate) fn effective_overlay_mtu(&self) -> u16 {
        self.config.with_snapshot(|snapshot| {
            crate::packet::mss::effective_overlay_mtu(&snapshot.peer.flags, true)
        })
    }

    pub(crate) fn packet_policy(&self) -> PeerPacketPolicy {
        self.config
            .with_snapshot(|snapshot| PeerPacketPolicy::from_flags(&snapshot.peer.flags))
    }

    pub(crate) fn host_routing_policy(&self) -> HostRoutingPolicy {
        self.config
            .with_snapshot(|snapshot| snapshot.peer.runtime.host_routing)
    }

    pub(crate) fn secure_mode(&self) -> Option<SecureModeConfig> {
        self.snapshot().runtime.secure_mode.clone()
    }

    pub(crate) fn instance_id(&self) -> uuid::Uuid {
        self.config.with_snapshot(|snapshot| {
            snapshot
                .peer
                .runtime
                .core
                .node
                .instance_id
                .map(uuid::Uuid::from_bytes)
                .unwrap_or_else(uuid::Uuid::nil)
        })
    }

    pub(crate) fn ipv4(&self) -> Option<Ipv4Inet> {
        self.config
            .with_snapshot(|snapshot| snapshot.peer.runtime.core.routes.ipv4)
    }

    pub(crate) fn ipv6(&self) -> Option<Ipv6Inet> {
        self.config
            .with_snapshot(|snapshot| snapshot.peer.runtime.core.routes.ipv6)
    }

    pub(crate) fn is_ip_local_ipv6(&self, ip: &std::net::Ipv6Addr) -> bool {
        self.ipv6().is_some_and(|address| address.address() == *ip)
            || self.public_ipv6_state.public_ipv6_lease_contains(ip)
    }

    pub(crate) fn proxy_cidrs(&self) -> Vec<Ipv4Cidr> {
        self.snapshot()
            .runtime
            .core
            .routes
            .proxy_networks
            .iter()
            .filter_map(|proxy| checked_ipv4_cidr(proxy.mapped.unwrap_or(proxy.real)))
            .collect()
    }

    pub(crate) fn proxy_networks(&self) -> Vec<ProxyNetworkConfig> {
        self.snapshot().runtime.core.routes.proxy_networks.clone()
    }

    pub(crate) fn hostname(&self) -> String {
        self.snapshot()
            .runtime
            .core
            .node
            .hostname
            .clone()
            .unwrap_or_default()
    }

    pub(crate) fn feature_flags(&self) -> PeerFeatureFlag {
        let snapshot = self.snapshot();
        let mut flags = snapshot.runtime.feature_flags;
        flags.avoid_relay_data = snapshot.flags.disable_relay_data
            || self.avoid_relay_data_preference.load(Ordering::Acquire);
        flags.ipv6_public_addr_provider |= self.public_ipv6_state.public_ipv6_provider_enabled();
        flags
    }

    pub(crate) fn set_avoid_relay_data_preference(&self, avoid_relay_data: bool) -> bool {
        let before = self.feature_flags().avoid_relay_data;
        self.avoid_relay_data_preference
            .store(avoid_relay_data, Ordering::Release);
        before != self.feature_flags().avoid_relay_data
    }

    pub(crate) fn subscribe_runtime_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.config.subscribe_peer_runtime_changes()
    }

    pub(crate) fn runtime_generation(&self) -> u64 {
        self.config.peer_runtime_generation()
    }

    pub(crate) fn easytier_version(&self) -> String {
        self.snapshot().easytier_version.clone()
    }

    pub(crate) fn ospf_update_my_foreign_network_interval_sec(&self) -> u64 {
        self.config
            .with_snapshot(|snapshot| snapshot.peer.ospf_update_my_foreign_network_interval_sec)
    }

    pub(crate) fn hmac_secret_digest(&self) -> bool {
        self.config
            .with_snapshot(|snapshot| snapshot.peer.hmac_secret_digest)
    }

    pub(crate) fn advertised_ipv6_public_addr_prefix(&self) -> Option<Ipv6Cidr> {
        self.public_ipv6_state.advertised_ipv6_public_addr_prefix()
    }

    pub(crate) fn is_ip_in_same_network(&self, ip: &IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => self.ipv4().is_some_and(|network| network.contains(ip)),
            IpAddr::V6(ip) => self.ipv6().is_some_and(|network| network.contains(ip)),
        }
    }

    pub(crate) fn pinned_remote_static_pubkey(
        &self,
        tunnel_info: Option<&TunnelInfo>,
    ) -> Option<String> {
        let remote_url = tunnel_info
            .and_then(|info| info.remote_addr.as_ref())?
            .url
            .parse::<url::Url>()
            .ok()?;
        self.snapshot()
            .pinned_peers
            .iter()
            .find(|(uri, _)| *uri == remote_url)
            .and_then(|(_, public_key)| public_key.clone())
    }

    pub(crate) fn secret_proof(&self, challenge: &[u8]) -> Option<Hmac<Sha256>> {
        let snapshot = self.snapshot();
        let secret = snapshot.runtime.network_identity.network_secret.as_ref()?;
        secret_proof_from_secret(secret, challenge)
    }

    pub(crate) fn secret_digest(&self, network_identity: &NetworkIdentity) -> NetworkSecretDigest {
        let snapshot = self.snapshot();
        if snapshot.hmac_secret_digest {
            snapshot
                .runtime
                .network_identity
                .network_secret
                .as_deref()
                .and_then(|secret| secret_proof_from_secret(secret, b"digest"))
                .map(|mac| mac.finalize().into_bytes().into())
                .unwrap_or_default()
        } else {
            network_identity.secret_digest().unwrap_or_default()
        }
    }

    pub(crate) fn peer_groups(&self, peer_id: PeerId) -> Vec<PeerGroupInfo> {
        self.snapshot()
            .peer_group_memberships
            .iter()
            .map(|group| {
                PeerGroupInfo::generate_with_proof(
                    group.group_name.clone(),
                    group.group_secret.clone(),
                    peer_id,
                )
            })
            .collect()
    }

    pub(crate) fn acl_group_declarations(&self) -> Vec<PeerGroupIdentity> {
        self.snapshot().acl_group_declarations.clone()
    }

    pub(crate) fn network_name(&self) -> String {
        self.config
            .with_snapshot(|v| v.peer.runtime.network_identity.network_name.clone())
    }

    pub(crate) fn disable_relay_data(&self) -> bool {
        self.packet_policy().disable_relay_data
    }

    pub(crate) fn is_ip_local_virtual_ip(&self, ip: &IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self
                .ipv4()
                .map(|addr| addr.address() == *v4)
                .unwrap_or(false),
            IpAddr::V6(v6) => self.is_ip_local_ipv6(v6),
        }
    }

    pub(crate) fn snapshot(&self) -> Arc<PeerRuntimeSnapshot> {
        self.config.snapshot().peer.clone()
    }

    pub(crate) fn runtime_config_store(&self) -> CoreRuntimeConfigStore {
        self.config.clone()
    }
}

impl PeerStunInfoSource for PeerSettings {
    fn stun_info(&self) -> StunInfo {
        self.stun_info_source
            .as_ref()
            .map(|source| source.stun_info())
            .unwrap_or_else(|| self.snapshot().runtime.stun_info.clone())
    }
}
