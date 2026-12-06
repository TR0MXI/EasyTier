//! 在进程内连接到另一个节点管理器的附属节点。每个节点拥有独立运行时，按普通节点身份参与路由、ACL 和生命周期管理；进程内连接经过认证。

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use parking_lot::Mutex as StdMutex;
use tokio::{runtime::Handle, sync::Mutex, task::JoinHandle};
use tokio_util::sync::CancellationToken;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::config::peers::{PeerNetworkConfig, RoutingAlgorithm};
use crate::{
    config::{
        PeerConnId, PeerId,
        peers::PeerRuntimeSnapshot,
        runtime::{CoreInstanceRuntimeConfig, CoreRuntimeConfig, CoreRuntimeConfigStore},
    },
    host::packet::{HostPacket, HostPacketReceiver, host_packet_channel},
    packet::ZCPacket,
    peers::{
        context::CorePeerContextAdapters, peer_manager::PeerManagerCore,
        public_ipv6::CorePublicIpv6Runtime,
    },
    tunnel::ring::create_ring_tunnel_pair,
};

/// 一个本地附属节点的配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachedPeerConfig {
    pub name: String,
    pub virtual_ip: cidr::Ipv4Inet,
    pub groups: Vec<String>,
    /// 调用方提供的身份密钥。在一次运行时生命周期内保持稳定，替换运行时可以轮换身份。
    pub identity_private_key: [u8; 32],
}

#[derive(Debug, Clone, Copy)]
struct AttachedConnections {
    network_peer_id: PeerId,
    network_conn_id: PeerConnId,
    attached_peer_id: PeerId,
    attached_conn_id: PeerConnId,
}
#[cfg(test)]
#[derive(Default)]
struct CleanupPause {
    started: tokio::sync::Notify,
    resume: tokio::sync::Notify,
    finished: tokio::sync::Notify,
}

struct AttachedCredentialRegistration {
    network_peer_manager: Arc<PeerManagerCore>,
    credential_id: Option<uuid::Uuid>,
    policy_task: Option<JoinHandle<()>>,
}

impl AttachedCredentialRegistration {
    fn register(
        network_peer_manager: Arc<PeerManagerCore>,
        network_runtime_config: CoreRuntimeConfigStore,
        public_key: [u8; 32],
        configured_groups: Vec<String>,
    ) -> anyhow::Result<Self> {
        let mut peer_changes = network_runtime_config.subscribe_peer_runtime_changes();
        let groups = effective_credential_groups(
            network_runtime_config.snapshot().as_ref(),
            &configured_groups,
        );
        let credential_id =
            network_peer_manager.register_ephemeral_credential(public_key, groups)?;
        let task_peer_manager = network_peer_manager.clone();
        let policy_task = tokio::spawn(async move {
            while peer_changes.changed().await.is_ok() {
                let _ = peer_changes.borrow_and_update();
                let groups = effective_credential_groups(
                    network_runtime_config.snapshot().as_ref(),
                    &configured_groups,
                );
                if task_peer_manager
                    .update_ephemeral_credential_groups(credential_id, groups)
                    .await
                    .is_none()
                {
                    return;
                }
            }
        });
        Ok(Self {
            network_peer_manager,
            credential_id: Some(credential_id),
            policy_task: Some(policy_task),
        })
    }

    async fn close(mut self) {
        if let Some(policy_task) = self.policy_task.take() {
            policy_task.abort();
            let _ = policy_task.await;
        }
        if let Some(credential_id) = self.credential_id.take() {
            self.network_peer_manager
                .revoke_ephemeral_credential_and_refresh(credential_id)
                .await;
        }
    }

    fn revoke(&mut self) {
        if let Some(credential_id) = self.credential_id.take() {
            self.network_peer_manager
                .revoke_ephemeral_credential(credential_id);
        }
    }
}

impl Drop for AttachedCredentialRegistration {
    fn drop(&mut self) {
        if let Some(policy_task) = self.policy_task.take() {
            policy_task.abort();
        }
        self.revoke();
    }
}
struct AttachedCleanupResources {
    connections: AttachedConnections,
    credential_registration: Option<AttachedCredentialRegistration>,
}

fn effective_credential_groups(
    network: &CoreInstanceRuntimeConfig,
    configured_groups: &[String],
) -> Vec<String> {
    network
        .peer
        .acl_group_declarations
        .iter()
        .filter(|declaration| configured_groups.contains(&declaration.group_name))
        .map(|declaration| declaration.group_name.clone())
        .collect()
}

fn build_attached_services(
    network: &CoreRuntimeConfig,
    credential_peer: bool,
) -> CoreRuntimeConfig {
    let mut services = network.clone();
    if credential_peer {
        services.acl = services.acl.for_credential_peer();
    }
    services
}

/// 在同一进程内与另一个管理器建立连接的完整节点。运行时持有附属管理器，调用方经宿主边界交换原始 IPv4 包。
pub struct AttachedPeerRuntime {
    network_peer_manager: Arc<PeerManagerCore>,
    peer_manager: Arc<PeerManagerCore>,
    packet_receiver: Mutex<HostPacketReceiver>,
    cleanup_resources: StdMutex<Option<AttachedCleanupResources>>,
    cleanup_done: CancellationToken,
    runtime_handle: Handle,
    closed: CancellationToken,
    #[cfg(test)]
    cleanup_pause: StdMutex<Option<Arc<CleanupPause>>>,
}

impl AttachedPeerRuntime {
    /// 创建、启动并以事务方式接入节点管理器。
    pub async fn connect(
        network_peer_manager: Arc<PeerManagerCore>,
        network_runtime_config: CoreRuntimeConfigStore,
        config: AttachedPeerConfig,
    ) -> anyhow::Result<Arc<Self>> {
        let runtime_handle = Handle::current();
        let network = network_runtime_config.snapshot();
        let (peer_snapshot, credential_public_key) = build_peer_snapshot(&network, &config)?;
        let credential_registration = match credential_public_key {
            Some(public_key) => Some(AttachedCredentialRegistration::register(
                network_peer_manager.clone(),
                network_runtime_config.clone(),
                public_key,
                config.groups.clone(),
            )?),
            None => None,
        };
        let services = build_attached_services(&network.services, credential_public_key.is_some());
        let runtime_config = CoreRuntimeConfigStore::new(services, Arc::new(peer_snapshot.clone()));
        let (packet_sender, packet_receiver) = host_packet_channel();
        let public_ipv6_runtime =
            CorePublicIpv6Runtime::new(runtime_config.clone(), Arc::new(()), Arc::new(()));
        let flags = peer_snapshot.flags.clone();
        let peer_manager = PeerManagerCore::new(
            PeerNetworkConfig {
                snapshot: peer_snapshot,
                route_algo: RoutingAlgorithm::Ospf,
                exit_nodes: Vec::new(),
                foreign_context_default_flags: flags,
            },
            Vec::new(),
            runtime_config,
            CorePeerContextAdapters {
                stun_info_source: Some(Arc::new(())),
                events: Arc::new(()),
                credential_storage: None,
                aead_factory: None,
            },
            network_peer_manager.attached_packet_binding(packet_sender),
            public_ipv6_runtime,
            Arc::new(()),
        )?;
        let peer_manager = Arc::new(peer_manager);
        if let Err(error) = peer_manager
            .follow_network_policy(network_runtime_config, config.groups)
            .await
        {
            peer_manager.clear_resources().await;
            return Err(error);
        }
        if let Err(error) = peer_manager.run().await {
            peer_manager.clear_resources().await;
            return Err(error.into());
        }

        let (network_tunnel, attached_tunnel) = create_ring_tunnel_pair();
        let (network_result, attached_result) = tokio::join!(
            network_peer_manager.add_attached_ring_tunnel_as_server(network_tunnel),
            peer_manager.add_attached_ring_client_tunnel(attached_tunnel),
        );
        let connections = match (network_result, attached_result) {
            (Ok((attached_peer_id, network_conn_id)), Ok((network_peer_id, attached_conn_id)))
                if attached_peer_id == peer_manager.my_peer_id()
                    && network_peer_id == network_peer_manager.my_peer_id() =>
            {
                AttachedConnections {
                    network_peer_id,
                    network_conn_id,
                    attached_peer_id,
                    attached_conn_id,
                }
            }
            (network_result, attached_result) => {
                let network_connection = network_result.as_ref().ok().copied();
                let attached_connection = attached_result.as_ref().ok().copied();
                cleanup_partial(
                    network_peer_manager,
                    peer_manager.clone(),
                    network_connection,
                    attached_connection,
                )
                .await;
                anyhow::bail!(
                    "failed to connect attached peer: \
                     network={network_result:?}, attached={attached_result:?}"
                );
            }
        };

        Ok(Arc::new(Self {
            network_peer_manager,
            peer_manager,
            packet_receiver: Mutex::new(packet_receiver),
            cleanup_resources: StdMutex::new(Some(AttachedCleanupResources {
                connections,
                credential_registration,
            })),
            cleanup_done: CancellationToken::new(),
            runtime_handle,
            closed: CancellationToken::new(),
            #[cfg(test)]
            cleanup_pause: StdMutex::new(None),
        }))
    }

    pub fn peer_id(&self) -> PeerId {
        self.peer_manager.my_peer_id()
    }
    #[cfg(test)]
    fn credential_id(&self) -> Option<uuid::Uuid> {
        self.cleanup_resources
            .lock()
            .as_ref()
            .and_then(|resources| resources.credential_registration.as_ref())
            .and_then(|registration| registration.credential_id)
    }

    /// 接收经过路由和 ACL 检查后交付给附属节点的包。
    pub async fn recv_packet(&self) -> Option<HostPacket> {
        let mut packet_receiver = self.packet_receiver.lock().await;
        tokio::select! {
            biased;
            _ = self.closed.cancelled() => None,
            packet = packet_receiver.recv() => packet,
        }
    }

    /// 以附属节点为来源注入原始 IPv4 包。
    pub async fn send_packet(&self, payload: &[u8]) -> anyhow::Result<()> {
        if self.closed.is_cancelled() {
            anyhow::bail!("attached peer is closed");
        }
        let destination = ipv4_destination(payload)?;
        self.peer_manager
            .send_msg_by_ip(
                ZCPacket::new_with_payload(payload),
                IpAddr::V4(destination),
                false,
            )
            .await?;
        Ok(())
    }

    fn start_cleanup(&self) {
        self.closed.cancel();
        let Some(resources) = self.cleanup_resources.lock().take() else {
            return;
        };
        let AttachedCleanupResources {
            connections,
            credential_registration,
        } = resources;
        let network_peer_manager = self.network_peer_manager.clone();
        let peer_manager = self.peer_manager.clone();
        let cleanup_done = self.cleanup_done.clone().drop_guard();
        #[cfg(test)]
        let cleanup_pause = self.cleanup_pause.lock().clone();
        self.runtime_handle.spawn(async move {
            let _cleanup_done = cleanup_done;
            let connection_cleanup = async move {
                #[cfg(test)]
                if let Some(pause) = cleanup_pause.as_ref() {
                    pause.started.notify_one();
                    pause.resume.notified().await;
                }
                cleanup(network_peer_manager, peer_manager, connections).await;
                #[cfg(test)]
                if let Some(pause) = cleanup_pause {
                    pause.finished.notify_one();
                }
            };
            if let Some(credential_registration) = credential_registration {
                tokio::join!(connection_cleanup, credential_registration.close());
            } else {
                connection_cleanup.await;
            }
        });
    }

    /// 幂等地关闭两端连接及附属管理器。
    pub async fn close(&self) {
        self.start_cleanup();
        self.cleanup_done.cancelled().await;
    }
}

impl Drop for AttachedPeerRuntime {
    fn drop(&mut self) {
        self.start_cleanup();
    }
}

fn ipv4_destination(payload: &[u8]) -> anyhow::Result<Ipv4Addr> {
    if payload.len() < 20 || payload[0] >> 4 != 4 {
        anyhow::bail!("invalid attached-peer IPv4 header");
    }
    let header_len = usize::from(payload[0] & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([payload[2], payload[3]]));
    if header_len < 20 || header_len > payload.len() || total_len != payload.len() {
        anyhow::bail!("invalid attached-peer IPv4 length");
    }
    Ok(Ipv4Addr::new(
        payload[16],
        payload[17],
        payload[18],
        payload[19],
    ))
}

fn build_peer_snapshot(
    network: &CoreInstanceRuntimeConfig,
    config: &AttachedPeerConfig,
) -> anyhow::Result<(PeerRuntimeSnapshot, Option<[u8; 32]>)> {
    network
        .peer
        .runtime
        .network_identity
        .network_secret
        .as_deref()
        .filter(|secret| !secret.is_empty())
        .ok_or_else(|| anyhow::anyhow!("attached peers require a non-empty network secret"))?;
    let address = config.virtual_ip.address();
    let client_network = config.virtual_ip.network();
    if address == client_network.first_address() || address == client_network.last_address() {
        anyhow::bail!("unusable attached-peer IPv4 address: {}", config.virtual_ip);
    }

    let mut snapshot = network.peer.as_ref().clone();
    snapshot.runtime.core.node.peer_id = None;
    snapshot.runtime.core.node.instance_id = None;
    snapshot.runtime.core.node.hostname = Some(config.name.clone());
    snapshot.runtime.core.routes.ipv4 = Some(config.virtual_ip);
    snapshot.runtime.core.routes.ipv6 = None;
    snapshot.runtime.core.routes.advertised_routes.clear();
    snapshot.runtime.core.routes.proxy_networks.clear();
    snapshot.runtime.core.routes.foreign_networks.clear();
    snapshot.runtime.core.peer_policy.p2p_enabled = false;
    snapshot.runtime.core.peer_policy.relay_peer_rpc = false;
    snapshot.runtime.core.peer_policy.relay_data = false;
    snapshot.runtime.stun_info = Default::default();
    let supports_conn_list_sync = snapshot.runtime.feature_flags.support_conn_list_sync;
    snapshot.runtime.feature_flags = Default::default();
    snapshot.runtime.feature_flags.support_conn_list_sync = supports_conn_list_sync;
    snapshot.runtime.feature_flags.disable_p2p = true;
    snapshot.runtime.feature_flags.need_p2p = false;
    snapshot.runtime.feature_flags.avoid_relay_data = true;
    snapshot.flags.disable_p2p = true;
    snapshot.flags.need_p2p = false;
    snapshot.flags.relay_all_peer_rpc = false;
    snapshot.flags.disable_relay_data = true;
    snapshot.flags.p2p_only = false;
    snapshot.pinned_peers.clear();
    snapshot.avoid_relay_data_preference = true;
    snapshot.peer_group_memberships.clear();

    let credential_public_key = if snapshot
        .runtime
        .secure_mode
        .as_ref()
        .is_some_and(|secure| secure.enabled)
    {
        let private = StaticSecret::from(config.identity_private_key);
        let public = PublicKey::from(&private);
        snapshot.runtime.network_identity.network_secret = None;
        snapshot.runtime.network_identity.network_secret_digest = None;
        snapshot.hmac_secret_digest = false;
        snapshot.acl_group_declarations.clear();
        snapshot.runtime.secure_mode = Some(crate::proto::common::SecureModeConfig {
            enabled: true,
            local_private_key: Some(BASE64_STANDARD.encode(private.as_bytes())),
            local_public_key: Some(BASE64_STANDARD.encode(public.as_bytes())),
        });
        Some(*public.as_bytes())
    } else {
        None
    };
    Ok((snapshot, credential_public_key))
}

async fn cleanup(
    network_peer_manager: Arc<PeerManagerCore>,
    attached_peer_manager: Arc<PeerManagerCore>,
    connections: AttachedConnections,
) {
    cleanup_partial(
        network_peer_manager,
        attached_peer_manager,
        Some((connections.attached_peer_id, connections.network_conn_id)),
        Some((connections.network_peer_id, connections.attached_conn_id)),
    )
    .await;
}

async fn cleanup_partial(
    network_peer_manager: Arc<PeerManagerCore>,
    attached_peer_manager: Arc<PeerManagerCore>,
    network_connection: Option<(PeerId, PeerConnId)>,
    attached_connection: Option<(PeerId, PeerConnId)>,
) {
    if let (Some((attached_peer_id, network_conn_id)), Some((network_peer_id, attached_conn_id))) =
        (network_connection, attached_connection)
    {
        let _ = tokio::join!(
            network_peer_manager.close_peer_conn(attached_peer_id, &network_conn_id),
            attached_peer_manager.close_peer_conn(network_peer_id, &attached_conn_id),
        );
    } else {
        if let Some((attached_peer_id, network_conn_id)) = network_connection {
            let _ = network_peer_manager
                .close_peer_conn(attached_peer_id, &network_conn_id)
                .await;
        }
        if let Some((network_peer_id, attached_conn_id)) = attached_connection {
            let _ = attached_peer_manager
                .close_peer_conn(network_peer_id, &attached_conn_id)
                .await;
        }
    }
    if let Some((attached_peer_id, _)) = network_connection {
        let _ = network_peer_manager
            .get_peer_map()
            .close_peer(attached_peer_id)
            .await;
    }
    if let Some((network_peer_id, _)) = attached_connection {
        let _ = attached_peer_manager
            .get_peer_map()
            .close_peer(network_peer_id)
            .await;
    }
    attached_peer_manager.clear_resources().await;
}

#[cfg(test)]
mod tests;
