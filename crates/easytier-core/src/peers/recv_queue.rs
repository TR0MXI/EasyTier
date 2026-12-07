use std::sync::Arc;

use tokio::sync::{mpsc, watch};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use super::{
    PeerPacketIngress,
    local_delivery::{LocalPacket, LocalPacketDelivery},
};
use crate::config::PeerConnectionOrigin;
use crate::{
    config::PeerId,
    packet::{PacketType, PeerManagerHeader, ZCPacket},
};

const PEER_CAPACITY: usize = 128;
const WORKER_CACHE_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

pub(super) struct PeerReceiveQueue {
    pub(super) sender: mpsc::Sender<ZCPacket>,
    closed: CancellationToken,
}

impl PeerReceiveQueue {
    pub(super) fn close(&self) {
        self.closed.cancel();
    }
}

impl Drop for PeerReceiveQueue {
    fn drop(&mut self) {
        self.close();
    }
}

pub(super) struct PeerDataWorkers {
    // 对端可能在管理器启动收包链前建连。
    delivery: watch::Sender<Option<Arc<LocalPacketDelivery>>>,
    closed: CancellationToken,
    tasks: TaskTracker,
}

impl PeerDataWorkers {
    pub(super) fn new() -> Self {
        Self {
            delivery: watch::Sender::new(None),
            closed: CancellationToken::new(),
            tasks: TaskTracker::new(),
        }
    }

    pub(super) fn start(&self, delivery: Arc<LocalPacketDelivery>) {
        self.delivery.send_if_modified(|slot| {
            if self.closed.is_cancelled() {
                return false;
            }
            *slot = Some(delivery);
            true
        });
    }

    pub(super) fn open_queue(&self) -> PeerReceiveQueue {
        let (sender, mut receiver) = mpsc::channel::<ZCPacket>(PEER_CAPACITY);
        let closed = self.closed.child_token();
        let worker_closed = closed.clone();
        let mut ready = self.delivery.subscribe();
        // 先登记工作任务再检查取消状态，确保并发停止能够等待其退出。
        let task = self.tasks.token();
        if !closed.is_cancelled() {
            tokio::spawn(async move {
                let _task = task;
                worker_closed
                    .run_until_cancelled(async move {
                        let delivery = {
                            let Ok(value) = ready.wait_for(Option::is_some).await else {
                                return;
                            };
                            value.as_ref().unwrap().clone()
                        };
                        drop(ready);
                        let mut worker = delivery.worker();
                        loop {
                            let packet = if worker.has_cache() {
                                match crate::foundation::time::timeout(
                                    WORKER_CACHE_IDLE_TIMEOUT,
                                    receiver.recv(),
                                )
                                .await
                                {
                                    Ok(Some(packet)) => packet,
                                    Ok(None) => break,
                                    Err(_) => {
                                        worker.on_idle();
                                        continue;
                                    }
                                }
                            } else {
                                match receiver.recv().await {
                                    Some(packet) => packet,
                                    None => break,
                                }
                            };
                            worker.deliver(LocalPacket::new(packet)).await;
                            // 队列非空时短批次排空，减少任务调度与缓存刷新开销。
                            for _ in 0..31 {
                                let Ok(packet) = receiver.try_recv() else {
                                    break;
                                };
                                worker.deliver(LocalPacket::new(packet)).await;
                            }
                        }
                    })
                    .await;
            });
        }
        PeerReceiveQueue { sender, closed }
    }

    pub(super) fn close(&self) {
        self.closed.cancel();
        self.delivery.send_replace(None);
    }

    pub(super) async fn wait_for_workers(&self) {
        self.tasks.close();
        self.tasks.wait().await;
    }

    #[cfg(test)]
    pub(super) fn worker_count(&self) -> usize {
        self.tasks.len()
    }
}

/// 握手时确定连接身份。接收数据时只执行依赖当前包的检查。
pub(super) struct DirectPeerData {
    pub(super) sender: mpsc::Sender<ZCPacket>,
    local_id: PeerId,
    remote_id: PeerId,
    secure_mode: bool,
}

impl DirectPeerData {
    pub(super) fn bind(
        sender: mpsc::Sender<ZCPacket>,
        local_id: PeerId,
        ingress: PeerPacketIngress,
        secure_mode: bool,
    ) -> Option<Self> {
        let PeerPacketIngress::Peer {
            peer_id, origin, ..
        } = ingress
        else {
            return None;
        };
        (origin != PeerConnectionOrigin::Attached).then_some(Self {
            sender,
            local_id,
            remote_id: peer_id,
            secure_mode,
        })
    }

    pub(super) fn accepts(&self, header: &PeerManagerHeader, batch_len: usize) -> bool {
        header.packet_type == PacketType::Data as u8
            && header.to_peer_id.get() == self.local_id
            && header.from_peer_id.get() == self.remote_id
            && header.forward_counter == 1
            && batch_len == 1
            // 中继密文与对应握手包必须在通用队列中保持顺序。
            && !(self.secure_mode && header.is_encrypted())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::PeerConnId, peers::packet_recv_chan_with_capacity};

    #[test]
    fn only_direct_local_data_uses_the_peer_queue() {
        let (data, _rx) = mpsc::channel(PEER_CAPACITY);
        let packet = |from, to, kind: PacketType| {
            let mut pkt = ZCPacket::new_with_payload(&[0]);
            pkt.fill_peer_manager_hdr(from, to, kind as u8);
            pkt
        };
        let ingress = PeerPacketIngress::Peer {
            peer_id: 22,
            conn_id: PeerConnId::nil(),
            origin: PeerConnectionOrigin::Listener,
        };
        let direct = packet(22, 101, PacketType::Data);
        let mut relayed = direct.clone();
        relayed.mut_peer_manager_header().unwrap().forward_counter += 1;
        let mut encrypted = direct.clone();
        encrypted
            .mut_peer_manager_header()
            .unwrap()
            .set_encrypted(true);
        let bound = DirectPeerData::bind(data.clone(), 101, ingress, true).unwrap();
        for fallback in [
            packet(23, 101, PacketType::Data),
            packet(22, 102, PacketType::Data),
            packet(22, 101, PacketType::RpcReq),
            packet(22, 101, PacketType::RelayHandshake),
            packet(22, 101, PacketType::ForeignNetworkPacket),
            relayed,
            encrypted.clone(),
            ZCPacket::batch(vec![direct.clone(), direct.clone()]),
        ] {
            assert!(!bound.accepts(
                fallback.peer_manager_header().unwrap(),
                fallback.batch_len()
            ));
        }
        let attached = PeerPacketIngress::Peer {
            peer_id: 22,
            conn_id: PeerConnId::nil(),
            origin: PeerConnectionOrigin::Attached,
        };
        assert!(DirectPeerData::bind(data.clone(), 101, attached, true).is_none());
        assert!(DirectPeerData::bind(data.clone(), 101, PeerPacketIngress::Local, true).is_none());
        assert!(bound.accepts(direct.peer_manager_header().unwrap(), direct.batch_len()));
        let legacy = DirectPeerData::bind(data, 101, ingress, false).unwrap();
        assert!(legacy.accepts(
            encrypted.peer_manager_header().unwrap(),
            encrypted.batch_len()
        ));
    }

    #[tokio::test]
    async fn full_peer_queues_apply_independent_backpressure_and_wake_on_close() {
        let workers = PeerDataWorkers::new();
        let (general, _recv) = packet_recv_chan_with_capacity(128);
        let a = workers.open_queue();
        let b = workers.open_queue();
        let large = vec![0; 64 * 1024];
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            for _ in 0..PEER_CAPACITY {
                a.sender
                    .send(ZCPacket::new_with_payload(&large))
                    .await
                    .unwrap();
            }
            let mut blocked_a = Box::pin(a.sender.send(ZCPacket::new_with_payload(&[42])));
            assert!(futures::poll!(&mut blocked_a).is_pending());
            for _ in 0..PEER_CAPACITY {
                b.sender
                    .send(ZCPacket::new_with_payload(&large))
                    .await
                    .unwrap();
            }
            let mut blocked_b = Box::pin(b.sender.send(ZCPacket::new_with_payload(&[43])));
            assert!(futures::poll!(&mut blocked_b).is_pending());
            general
                .send(ZCPacket::new_with_payload(&[0]))
                .await
                .unwrap();

            a.close();
            assert_eq!(blocked_a.await.unwrap_err().0.payload(), &[42]);
            assert!(futures::poll!(&mut blocked_b).is_pending());
            workers.close();
            workers.wait_for_workers().await;
            assert_eq!(blocked_b.await.unwrap_err().0.payload(), &[43]);
            assert!(workers.open_queue().sender.is_closed());
        })
        .await
        .unwrap();
    }
}
