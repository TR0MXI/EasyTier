use parking_lot::Mutex;
use std::sync::Arc;

use tokio::task::JoinHandle;

use crate::host::packet::{HostPacketReceiver, PacketSink, PacketSinkTryWriteResult};

/// 负责将实例出站包交给宿主的接口。
#[async_trait::async_trait]
pub trait PacketEgressHost: Send + Sync + 'static {
    /// 启动出站包的交付。
    async fn start(&self, receiver: HostPacketReceiver) -> anyhow::Result<()>;

    /// 停止出站包交付并等待任务结束。
    async fn stop(&self);

    /// 发出停止交付的请求。
    fn request_stop(&self) {}
}

pub(crate) struct PacketSinkEgress {
    sink: Arc<dyn PacketSink>,
    task: Mutex<Option<JoinHandle<()>>>,
    started: std::sync::atomic::AtomicBool,
}

impl PacketSinkEgress {
    pub(crate) fn new(sink: Arc<dyn PacketSink>) -> Self {
        Self {
            sink,
            task: Mutex::new(None),
            started: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

#[async_trait::async_trait]
impl PacketEgressHost for PacketSinkEgress {
    async fn start(&self, mut receiver: HostPacketReceiver) -> anyhow::Result<()> {
        if self.started.swap(true, std::sync::atomic::Ordering::AcqRel) {
            anyhow::bail!("packet egress is one-shot and already started");
        }
        let sink = self.sink.clone();
        let task = tokio::spawn(async move {
            let mut batch = Vec::with_capacity(32);
            while receiver.recv_many(&mut batch, 32).await > 0 {
                for packet in batch.drain(..) {
                    let result = match sink.try_write_packet(packet) {
                        Ok(PacketSinkTryWriteResult::Written) => Ok(()),
                        Ok(PacketSinkTryWriteResult::WouldBlock(packet)) => {
                            sink.write_packet(packet).await
                        }
                        Err(error) => Err(error),
                    };
                    if let Err(error) = result {
                        tracing::warn!(?error, "host packet sink rejected an egress packet");
                    }
                }
            }
        });
        *self.task.lock() = Some(task);
        Ok(())
    }

    async fn stop(&self) {
        let task = self.task.lock().take();
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
    }

    fn request_stop(&self) {
        if let Some(task) = self.task.lock().take() {
            task.abort();
        }
    }
}

impl Drop for PacketSinkEgress {
    fn drop(&mut self) {
        if let Some(task) = self.task.lock().take() {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::foundation::time::{Duration, timeout};
    use crate::host::packet::{HostPacket, host_packet_channel};

    use super::*;

    #[tokio::test]
    async fn packet_egress_forwards_to_host_sink_and_joins_on_stop() {
        let (core_tx, core_rx) = host_packet_channel();
        let (host_tx, mut host_rx) = tokio::sync::mpsc::channel(1);
        let egress = PacketSinkEgress::new(Arc::new(host_tx));
        egress.start(core_rx).await.unwrap();

        core_tx
            .send(HostPacket::copy_from_payload(b"packet"))
            .await
            .unwrap();
        let packet = timeout(Duration::from_secs(1), host_rx.recv())
            .await
            .expect("packet egress did not forward to the host")
            .expect("host packet channel closed");
        assert_eq!(packet, b"packet");

        egress.stop().await;
        let (_core_tx, core_rx) = host_packet_channel();
        assert!(egress.start(core_rx).await.is_err());
    }
}
