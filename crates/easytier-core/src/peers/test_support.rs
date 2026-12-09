//! 测试通过真实的配置仓库创建节点，只替换测试需要的宿主能力。
use std::{pin::Pin, sync::Arc};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use easytier_proto::common::{Flags, SecureModeConfig};
use futures::{SinkExt as _, StreamExt as _};
use x25519_dalek::{PublicKey, StaticSecret};

use super::{
    conn::{peer_conn::PeerConn, peer_session::PeerSessionStore},
    context::{CorePeerContext, CorePeerContextAdapters, NetworkIdentity},
};
use crate::{
    config::{
        PeerId,
        peers::PeerRuntimeSnapshot,
        runtime::{CoreRuntimeConfig, CoreRuntimeConfigStore},
    },
    foundation::time::{Duration, timeout},
    packet::{PacketType, ZCPacket},
    tunnel::{Tunnel, TunnelError, ZCPacketSink, ZCPacketStream, ring::create_ring_tunnel_pair},
};

#[derive(Default)]
pub(crate) struct TestPeerConfig(pub(crate) PeerRuntimeSnapshot);

impl TestPeerConfig {
    pub(crate) fn new(identity: NetworkIdentity) -> Self {
        let mut config = Self::default();
        config.0.runtime.network_identity = identity;
        config
    }
    pub(crate) fn with_flags(mut self, flags: Flags) -> Self {
        self.0.flags = flags;
        self
    }
    pub(crate) fn with_secure_mode(mut self, secure_mode: SecureModeConfig) -> Self {
        self.0.flags.encryption_algorithm = "aes-gcm".to_owned();
        self.0.runtime.secure_mode = Some(secure_mode);
        self
    }
    pub(crate) fn build(self) -> CorePeerContext {
        CorePeerContext::new(
            CoreRuntimeConfigStore::new(CoreRuntimeConfig::default(), Arc::new(self.0)),
            Arc::new(()),
            CorePeerContextAdapters {
                stun_info_source: None,
                events: Arc::new(()),
                credential_storage: None,
                aead_factory: None,
            },
        )
    }
}

pub(crate) fn test_static_keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
    let private = StaticSecret::from([seed; 32]);
    let public = PublicKey::from(&private);
    (private.to_bytes(), public.to_bytes())
}

pub(crate) fn secure_mode_config(seed: u8) -> SecureModeConfig {
    let (private, public) = test_static_keypair(seed);
    SecureModeConfig {
        enabled: true,
        local_private_key: Some(BASE64_STANDARD.encode(private)),
        local_public_key: Some(BASE64_STANDARD.encode(public)),
    }
}

pub(crate) async fn connect_peer_conn_pair(
    client_id: PeerId,
    client_ctx: Arc<CorePeerContext>,
    client_sessions: Arc<PeerSessionStore>,
    server_id: PeerId,
    server_ctx: Arc<CorePeerContext>,
    server_sessions: Arc<PeerSessionStore>,
) -> (PeerConn, PeerConn) {
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let mut client = PeerConn::new(client_id, client_ctx, client_tunnel, client_sessions);
    let mut server = PeerConn::new(server_id, server_ctx, server_tunnel, server_sessions);
    let (client_ret, server_ret) = tokio::join!(
        client.do_handshake_as_client(),
        server.do_handshake_as_server_ext(|_, _| Ok(())),
    );
    client_ret.unwrap();
    server_ret.unwrap();
    (client, server)
}

/// Test-only Noise endpoint that speaks the PeerConn handshake over one end of
/// a memory tunnel. It lets tests send arbitrary handshake messages and inspect
/// raw wire traffic without duplicating Noise state setup.
pub(crate) struct NoiseTestPeer {
    peer_id: PeerId,
    hs: snow::HandshakeState,
    stream: Pin<Box<dyn ZCPacketStream>>,
    sink: Pin<Box<dyn ZCPacketSink>>,
}

impl NoiseTestPeer {
    pub(crate) fn new(peer_id: PeerId, tunnel: Box<dyn Tunnel>, initiator: bool) -> Self {
        Self::with_seed(peer_id, tunnel, initiator, 0x11)
    }

    pub(crate) fn with_seed(
        peer_id: PeerId,
        tunnel: Box<dyn Tunnel>,
        initiator: bool,
        seed: u8,
    ) -> Self {
        let (private, _) = test_static_keypair(seed);
        let builder = snow::Builder::new("Noise_XX_25519_ChaChaPoly_SHA256".parse().unwrap())
            .prologue(b"easytier-peerconn-noise")
            .unwrap()
            .local_private_key(&private)
            .unwrap();
        let hs = if initiator {
            builder.build_initiator()
        } else {
            builder.build_responder()
        }
        .unwrap();
        let (stream, sink) = tunnel.split();
        Self {
            peer_id,
            hs,
            stream,
            sink,
        }
    }

    pub(crate) async fn send(
        &mut self,
        msg: impl prost::Message,
        packet_type: PacketType,
        dst: PeerId,
    ) {
        let mut noise_msg = vec![0u8; 4096];
        let len = self
            .hs
            .write_message(&msg.encode_to_vec(), &mut noise_msg)
            .unwrap();
        let mut packet = ZCPacket::new_with_payload(&noise_msg[..len]);
        packet.fill_peer_manager_hdr(self.peer_id, dst, packet_type as u8);
        self.sink.send(packet).await.unwrap();
    }

    /// Returns the decoded message and the sender's peer ID.
    pub(crate) async fn recv<Msg: prost::Message + Default>(
        &mut self,
        packet_type: PacketType,
    ) -> (Msg, PeerId) {
        let packet = self.stream.next().await.unwrap().unwrap();
        assert_eq!(
            packet.peer_manager_header().unwrap().packet_type,
            packet_type as u8
        );
        let mut payload = vec![0u8; 4096];
        let len = self
            .hs
            .read_message(packet.payload(), &mut payload)
            .unwrap();
        (
            Msg::decode(&payload[..len]).unwrap(),
            packet.get_src_peer_id().unwrap(),
        )
    }

    pub(crate) async fn recv_raw_timeout(
        &mut self,
        wait: Duration,
    ) -> Option<Option<Result<ZCPacket, TunnelError>>> {
        timeout(wait, self.stream.next()).await.ok()
    }
}
