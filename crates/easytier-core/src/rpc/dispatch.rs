//! 分派一条已解码的 RPC 请求，可用于不同传输方式。

use bytes::Bytes;
use std::time::Duration;

use crate::{
    config::PeerId,
    foundation::time::timeout,
    proto::{
        common::{RpcDescriptor, RpcRequest, TunnelInfo},
        rpc_types::{
            controller::{BaseController, Controller as _},
            error::Result,
        },
    },
    rpc::service_registry::ServiceRegistry,
};

tokio::task_local! {
    static RPC_FROM_PEER_ID: Option<PeerId>;
}

/// Source from the checked packet envelope. Authentication depends on its transport.
pub(crate) fn current_rpc_from_peer_id() -> Option<PeerId> {
    RPC_FROM_PEER_ID.try_with(|peer_id| *peer_id).ok().flatten()
}

pub(crate) fn verify_rpc_sender_peer_id(claimed_peer_id: PeerId, context: &str) -> Result<()> {
    if let Some(authenticated_peer) = current_rpc_from_peer_id()
        && authenticated_peer != claimed_peer_id
    {
        return Err(crate::proto::rpc_types::error::Error::MalformatRpcPacket(
            format!(
                "{context} {claimed_peer_id} does not match authenticated sender {authenticated_peer}"
            ),
        ));
    }
    Ok(())
}

pub(crate) async fn dispatch_request(
    registry: &ServiceRegistry,
    descriptor: RpcDescriptor,
    request: RpcRequest,
    tunnel_info: Option<TunnelInfo>,
    authenticated_from_peer: Option<PeerId>,
) -> Result<Bytes> {
    RPC_FROM_PEER_ID
        .scope(
            authenticated_from_peer,
            dispatch_payload(
                registry,
                descriptor,
                Bytes::from(request.request),
                Some(Duration::from_millis(request.timeout_ms as u64)),
                tunnel_info,
            ),
        )
        .await
}

pub(crate) async fn dispatch_payload(
    registry: &ServiceRegistry,
    descriptor: RpcDescriptor,
    raw_request: Bytes,
    timeout_duration: Option<Duration>,
    tunnel_info: Option<TunnelInfo>,
) -> Result<Bytes> {
    let mut controller = BaseController::default();
    controller.set_raw_input(raw_request.clone());
    controller.set_tunnel_info(tunnel_info);
    let call = registry.call_method(descriptor, controller.clone(), raw_request);
    let response = match timeout_duration {
        Some(duration) => timeout(duration, call).await??,
        None => call.await?,
    };
    Ok(controller.get_raw_output().unwrap_or(response))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::rpc_types::error::Error;

    #[tokio::test]
    async fn verify_rpc_sender_peer_id_checks_authenticated_task_local() {
        assert!(verify_rpc_sender_peer_id(10, "ctx").is_ok());
        RPC_FROM_PEER_ID
            .scope(None, async {
                assert!(verify_rpc_sender_peer_id(10, "ctx").is_ok());
            })
            .await;
        RPC_FROM_PEER_ID
            .scope(Some(0), async {
                assert!(verify_rpc_sender_peer_id(0, "ctx").is_ok());
                let err = verify_rpc_sender_peer_id(1, "report_peers my_peer_id").unwrap_err();
                assert!(matches!(
                    err,
                    Error::MalformatRpcPacket(msg)
                        if msg == "report_peers my_peer_id 1 does not match authenticated sender 0"
                ));
            })
            .await;
    }
}
