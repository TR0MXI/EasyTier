use super::{
    WrappedTransportDatagram, WrappedTransportDirections, WrappedTransportEngineStart,
    WrappedTransportKind,
};

#[derive(Default)]
pub(super) struct WrappedTransportPacketState;

#[derive(Default)]
pub(crate) struct WrappedTransportPacketPlane;

impl WrappedTransportPacketPlane {
    pub(super) fn has_partial_start(&self, _state: &WrappedTransportPacketState) -> bool {
        false
    }

    pub(super) fn clear_connect_ready(&self, _state: &mut WrappedTransportPacketState) {}

    pub(super) async fn stop_source(
        &self,
        _state: &mut WrappedTransportPacketState,
        _transport: WrappedTransportKind,
    ) {
    }

    pub(super) async fn stop_destination(&self, _state: &mut WrappedTransportPacketState) {}

    pub(super) async fn start_destinations(
        &self,
        _state: &mut WrappedTransportPacketState,
        _kcp_directions: WrappedTransportDirections,
        _quic_directions: WrappedTransportDirections,
        _kcp_available: bool,
        _quic_available: bool,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    pub(super) fn engine_start(
        &self,
        _state: &WrappedTransportPacketState,
        _transport: WrappedTransportKind,
        directions: WrappedTransportDirections,
        my_peer_id: u32,
        overlay_mtu: u16,
        datagrams: tokio::sync::mpsc::Sender<WrappedTransportDatagram>,
    ) -> WrappedTransportEngineStart {
        WrappedTransportEngineStart {
            directions,
            my_peer_id,
            overlay_mtu,
            datagrams,
        }
    }

    pub(super) async fn start_source(
        &self,
        _state: &mut WrappedTransportPacketState,
        _transport: WrappedTransportKind,
        _directions: WrappedTransportDirections,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    pub(super) fn mark_source_connect_ready(
        &self,
        _state: &mut WrappedTransportPacketState,
        _transport: WrappedTransportKind,
        _directions: WrappedTransportDirections,
    ) {
    }
}
