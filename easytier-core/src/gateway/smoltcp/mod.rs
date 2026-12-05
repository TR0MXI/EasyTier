mod stack;

pub(super) use easytier_smoltcp::{
    BufferSize, Net, NetConfig, TcpListener, TcpStream, UdpSocket, channel_device,
};
pub(super) use stack::{SmolTcpStack, output_dst_ip};

// WASI 的睡眠任务登记归属域的截止时间，让宿主唤醒正确的来宾实例。
#[cfg(any(test, target_os = "wasi"))]
impl easytier_smoltcp::StackTimer for crate::foundation::time::Sleep {
    fn reset_after(self: std::pin::Pin<&mut Self>, delay: std::time::Duration) {
        self.reset(crate::foundation::time::Instant::now() + delay);
    }
}
