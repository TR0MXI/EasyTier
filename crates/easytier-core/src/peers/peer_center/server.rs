use std::{
    collections::BTreeMap,
    hash::{Hash, Hasher},
    sync::Arc,
};

use parking_lot::RwLock;
use tokio::task::JoinSet;

use crate::{
    config::PeerId,
    proto::{
        peer_rpc::{
            GetGlobalPeerMapRequest, GetGlobalPeerMapResponse, PeerCenterRpc, PeerInfoForGlobalMap,
            ReportPeersRequest, ReportPeersResponse,
        },
        rpc_types::{self, controller::BaseController},
    },
};

use super::Digest;

#[derive(Debug, Clone)]
struct PeerCenterInfoEntry {
    peer_info: PeerInfoForGlobalMap,
    update_time: crate::foundation::time::Instant,
}

#[derive(Debug, Default)]
struct PeerCenterServerState {
    peer_infos: BTreeMap<PeerId, PeerCenterInfoEntry>,
    digest: Digest,
}

#[derive(Clone, Debug)]
pub struct PeerCenterServer {
    state: Arc<RwLock<PeerCenterServerState>>,
    _tasks: Arc<JoinSet<()>>,
}

impl PeerCenterServer {
    pub fn new() -> Self {
        let state = Arc::new(RwLock::new(PeerCenterServerState::default()));
        let weak_state = Arc::downgrade(&state);
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            loop {
                crate::foundation::time::sleep(std::time::Duration::from_secs(10)).await;
                let Some(state) = weak_state.upgrade() else {
                    break;
                };
                PeerCenterServer::clean_outdated_peer_data(&state);
            }
        });

        PeerCenterServer {
            state,
            _tasks: Arc::new(tasks),
        }
    }

    fn clean_outdated_peer_data(state: &RwLock<PeerCenterServerState>) {
        let mut state = state.write();
        let previous_len = state.peer_infos.len();
        state
            .peer_infos
            .retain(|_, entry| entry.update_time.elapsed() < std::time::Duration::from_secs(180));
        if state.peer_infos.len() != previous_len {
            state.digest = Self::calc_global_digest_data(&state.peer_infos);
        }
    }

    fn calc_global_digest_data(peer_infos: &BTreeMap<PeerId, PeerCenterInfoEntry>) -> Digest {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        peer_infos.len().hash(&mut hasher);
        for (src_peer_id, entry) in peer_infos {
            src_peer_id.hash(&mut hasher);
            entry.peer_info.direct_peers.len().hash(&mut hasher);
            for (dst_peer_id, peer_info) in &entry.peer_info.direct_peers {
                dst_peer_id.hash(&mut hasher);
                peer_info.latency_ms.hash(&mut hasher);
            }
        }
        hasher.finish()
    }
}

#[async_trait::async_trait]
impl PeerCenterRpc for PeerCenterServer {
    type Controller = BaseController;

    #[tracing::instrument(skip(self, req))]
    async fn report_peers(
        &self,
        _: BaseController,
        req: ReportPeersRequest,
    ) -> Result<ReportPeersResponse, rpc_types::error::Error> {
        let my_peer_id = req.my_peer_id;
        crate::rpc::dispatch::verify_rpc_sender_peer_id(my_peer_id, "report_peers my_peer_id")?;
        let peers = req.peer_infos.unwrap_or_default();

        tracing::debug!("receive report_peers");

        let mut state = self.state.write();
        let now = crate::foundation::time::Instant::now();
        if let Some(existing) = state.peer_infos.get_mut(&my_peer_id)
            && existing.peer_info == peers
        {
            existing.update_time = now;
            return Ok(ReportPeersResponse::default());
        }
        state.peer_infos.insert(
            my_peer_id,
            PeerCenterInfoEntry {
                peer_info: peers,
                update_time: now,
            },
        );
        state.digest = PeerCenterServer::calc_global_digest_data(&state.peer_infos);

        Ok(ReportPeersResponse::default())
    }

    #[tracing::instrument(skip(self, req))]
    async fn get_global_peer_map(
        &self,
        _: BaseController,
        req: GetGlobalPeerMapRequest,
    ) -> Result<GetGlobalPeerMapResponse, rpc_types::error::Error> {
        let digest = req.digest;

        let state = self.state.read();
        if digest == state.digest && digest != 0 {
            return Ok(GetGlobalPeerMapResponse::default());
        }

        let global_peer_map = state
            .peer_infos
            .iter()
            .map(|(peer_id, entry)| (*peer_id, entry.peer_info.clone()))
            .collect();

        Ok(GetGlobalPeerMapResponse {
            global_peer_map,
            digest: Some(state.digest),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::peer_rpc::DirectConnectedPeerInfo;

    async fn report_peer(server: &PeerCenterServer, my_peer_id: PeerId, direct: &[(PeerId, i32)]) {
        let mut peers = PeerInfoForGlobalMap::default();
        for &(dst, latency_ms) in direct {
            peers
                .direct_peers
                .insert(dst, DirectConnectedPeerInfo { latency_ms });
        }
        server
            .report_peers(
                BaseController::default(),
                ReportPeersRequest {
                    my_peer_id,
                    peer_infos: Some(peers),
                },
            )
            .await
            .unwrap();
    }

    async fn fetch_map(server: &PeerCenterServer, digest: Digest) -> GetGlobalPeerMapResponse {
        server
            .get_global_peer_map(
                BaseController::default(),
                GetGlobalPeerMapRequest { digest },
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn server_clones_share_instance_data() {
        let server = PeerCenterServer::new();
        let server_clone = server.clone();

        report_peer(&server, 99, &[(100, 3)]).await;

        let resp = fetch_map(&server_clone, 0).await;
        assert_eq!(1, resp.global_peer_map.len());
        assert!(resp.global_peer_map[&99].direct_peers.contains_key(&100));
    }

    #[tokio::test]
    async fn independent_server_instances_do_not_share_data() {
        let server_a = PeerCenterServer::new();
        let server_b = PeerCenterServer::new();

        report_peer(&server_a, 100, &[(101, 5)]).await;

        assert_eq!(1, fetch_map(&server_a, 0).await.global_peer_map.len());
        assert!(fetch_map(&server_b, 0).await.global_peer_map.is_empty());
    }

    #[tokio::test]
    async fn peer_report_replaces_removed_neighbors() {
        let server = PeerCenterServer::new();
        report_peer(&server, 99, &[(100, 3)]).await;
        let initial = fetch_map(&server, 0).await;

        report_peer(&server, 99, &[]).await;
        let updated = fetch_map(&server, initial.digest.unwrap()).await;

        assert!(
            updated.digest.is_some(),
            "removed peer did not change digest"
        );
        assert!(
            updated
                .global_peer_map
                .get(&99)
                .is_none_or(|peers| peers.direct_peers.is_empty())
        );
    }

    #[tokio::test]
    async fn peer_latency_change_invalidates_digest() {
        let server = PeerCenterServer::new();
        report_peer(&server, 99, &[(100, 3)]).await;
        let initial = fetch_map(&server, 0).await;

        report_peer(&server, 99, &[(100, 30)]).await;
        let updated = fetch_map(&server, initial.digest.unwrap()).await;

        assert_eq!(
            updated.global_peer_map[&99].direct_peers[&100].latency_ms,
            30
        );
    }

    #[tokio::test]
    async fn expired_peer_report_invalidates_digest() {
        let server = PeerCenterServer::new();
        report_peer(&server, 99, &[(100, 3)]).await;
        let initial = fetch_map(&server, 0).await;
        server
            .state
            .write()
            .peer_infos
            .get_mut(&99)
            .unwrap()
            .update_time =
            crate::foundation::time::Instant::now() - std::time::Duration::from_secs(181);

        PeerCenterServer::clean_outdated_peer_data(&server.state);
        let updated = fetch_map(&server, initial.digest.unwrap()).await;

        assert!(
            updated.digest.is_some(),
            "expired peer did not change digest"
        );
        assert!(!updated.global_peer_map.contains_key(&99));
    }

    #[tokio::test]
    async fn report_peers_rejects_mismatched_authenticated_sender_over_rpc_server() {
        use prost::Message as _;

        let center = PeerCenterServer::new();
        let rpc_server = crate::rpc::server::Server::new();
        let svc = crate::proto::peer_rpc::PeerCenterRpcServer::new(center.clone());
        let desc = crate::proto::rpc_types::handler::Handler::service_descriptor(&svc);
        let rpc_desc = crate::proto::common::RpcDescriptor {
            domain_name: "net".to_owned(),
            proto_name: crate::proto::rpc_types::descriptor::ServiceDescriptor::proto_name(&desc)
                .to_owned(),
            service_name: crate::proto::rpc_types::descriptor::ServiceDescriptor::name(&desc)
                .to_owned(),
            method_index: 1,
        };
        rpc_server.registry().register(svc, "net");
        rpc_server.run();

        let content = crate::proto::common::RpcRequest {
            request: ReportPeersRequest {
                my_peer_id: 99,
                peer_infos: Some(PeerInfoForGlobalMap::default()),
            }
            .encode_to_vec(),
            timeout_ms: 1000,
            ..Default::default()
        }
        .encode_to_vec();
        let mut stream = rpc_server.get_transport_stream();
        for from_peer in [42, 0] {
            let pkt =
                crate::rpc::packet::try_build_rpc_packet(crate::rpc::packet::BuildRpcPacketArgs {
                    from_peer,
                    to_peer: 1,
                    rpc_desc: rpc_desc.clone(),
                    transaction_id: 7,
                    is_req: true,
                    content: &content,
                    trace_id: 0,
                    compression_info: crate::proto::common::RpcCompressionInfo {
                        algo: crate::proto::common::CompressionAlgoPb::None as i32,
                        accepted_algo: crate::proto::common::CompressionAlgoPb::None as i32,
                    },
                })
                .unwrap()
                .pop()
                .unwrap();

            let (_, rpc_resp) =
                crate::rpc::server::dispatch_rpc_packet_for_test(&rpc_server, &mut stream, pkt)
                    .await;
            let err = rpc_resp
                .error
                .expect("spoofed report_peers my_peer_id must be rejected");
            assert!(
                matches!(
                    err.error_kind,
                    Some(crate::proto::error::error::ErrorKind::MalformatRpcPacket(_))
                ),
                "expected MalformatRpcPacket, got {err:?}"
            );
            assert!(center.state.read().peer_infos.is_empty());
        }
        rpc_server.stop().await;
    }
}
