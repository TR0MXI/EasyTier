use easytier_proto::api::{
    instance::{PeerInfo, list_peer_route_pair},
    manage::{MyNodeInfo, NetworkInstanceRunningInfo},
};

use crate::instance::{CoreInstance, CoreInstanceHost, CoreInstanceState};

/// 根据核心实例的实时信息构建进程管理快照。
#[allow(deprecated)]
pub async fn network_instance_running_info<H>(
    instance: &CoreInstance<H>,
) -> anyhow::Result<NetworkInstanceRunningInfo>
where
    H: CoreInstanceHost,
{
    let state = instance.state();
    let running = !matches!(
        state,
        CoreInstanceState::Created | CoreInstanceState::Stopped
    );
    if state != CoreInstanceState::Running {
        return Ok(NetworkInstanceRunningInfo {
            running,
            error_msg: instance.latest_error(),
            ..Default::default()
        });
    }

    let diagnostics = instance.diagnostics();
    let peers = diagnostics
        .peer_snapshots()
        .await
        .into_iter()
        .map(|snapshot| PeerInfo {
            peer_id: snapshot.peer_id,
            default_conn_id: snapshot.default_conn_id.map(Into::into),
            directly_connected_conns: snapshot
                .directly_connected_conns
                .into_iter()
                .map(Into::into)
                .collect(),
            conns: snapshot.conns.into_iter().map(Into::into).collect(),
        })
        .collect::<Vec<_>>();
    let node = diagnostics.node_snapshot().await;
    let routes = diagnostics
        .route_snapshots()
        .await
        .into_iter()
        .map(Into::into)
        .collect::<Vec<_>>();
    let peer_route_pairs = list_peer_route_pair(&peers, routes.iter().cloned());
    let dev_name = instance
        .toml_config()
        .map(|config| config.get_flags().dev_name)
        .unwrap_or_default();

    Ok(NetworkInstanceRunningInfo {
        dev_name,
        my_node_info: Some(MyNodeInfo {
            virtual_ipv4: node.ipv4_addr.map(Into::into),
            virtual_ipv6: node.ipv6_addr.map(Into::into),
            hostname: node.hostname,
            version: node.version,
            ips: Some(node.ip_list),
            stun_info: Some(node.stun_info),
            listeners: node.listeners.into_iter().map(Into::into).collect(),
            // 仅在显式查询入口配置的 RPC 中返回客户端私钥。
            vpn_portal_cfg: None,
            peer_id: node.peer_id,
        }),
        events: diagnostics.management_events(),
        routes,
        peers,
        peer_route_pairs,
        running,
        error_msg: instance.latest_error(),
        foreign_network_summary: Some(diagnostics.foreign_network_route_summary().await),
    })
}
