use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::Duration,
};

use rand::{RngExt, rng};
use tokio::sync::broadcast;

use crate::{
    config::PeerId,
    foundation::time::{Instant, timeout},
    packet::{PacketType, ZCPacket},
    peers::{
        conn::{peer_conn_liveness::PeerConnLiveness, selection::LinkQuality},
        context::PeerTraffic,
        error::Error,
    },
    tunnel::{
        mpsc::MpscTunnelSender,
        stats::{Throughput, WindowLatency},
    },
};

#[derive(Debug)]
enum PingResponse {
    Pong(u128),
    LatePong(u128),
    LivenessEcho,
}

const QUEUE_RTT_WINDOW: Duration = Duration::from_secs(45);
const QUEUE_RTT_MULTIPLIER: u32 = 2;
const MIN_QUEUE_DELAY_US: u32 = 50_000;
const ACTIVE_SINGLE_CONN_MAX_PING_INTERVAL: Duration = Duration::from_secs(6);
const RECENT_PROBE_RING_SIZE: usize = 3;
const SHORT_LOSS_WINDOW_SIZE: usize = 20;
/// 高丢包断连后重建直连时所需的连续健康探测次数（试用期按 500ms 探测，正常恢复约 5s 转正）。
pub(crate) const FLAP_PROBATION_PROBES: u32 = 10;
const PROBATION_PROBE_INTERVAL: Duration = Duration::from_millis(500);
const PROBATION_CLEAN_LOSS_BPS: u32 = 500; // 5%

/// 固定长度 20 样本短窗丢包统计（启动阶段分母下限为 20，避免首包偶发丢失即报告 100% 丢包）。
struct ShortLossWindow {
    ring: [bool; SHORT_LOSS_WINDOW_SIZE],
    cursor: usize,
    losses: u32,
}

impl Default for ShortLossWindow {
    fn default() -> Self {
        Self {
            ring: [false; SHORT_LOSS_WINDOW_SIZE],
            cursor: 0,
            losses: 0,
        }
    }
}

impl ShortLossWindow {
    fn record(&mut self, lost: bool) {
        let prev = self.ring[self.cursor];
        if prev {
            self.losses = self.losses.saturating_sub(1);
        }
        self.ring[self.cursor] = lost;
        if lost {
            self.losses = self.losses.saturating_add(1);
        }
        self.cursor = (self.cursor + 1) % SHORT_LOSS_WINDOW_SIZE;
    }

    fn loss_bps(&self) -> u32 {
        (self.losses * 10_000) / (SHORT_LOSS_WINDOW_SIZE as u32)
    }
}

#[derive(Default)]
struct QueueDelayEstimate {
    samples: VecDeque<(Instant, u32)>,
    baseline_us: Option<u32>,
}

impl QueueDelayEstimate {
    fn record_baseline(&mut self, now: Instant, rtt_us: u32) -> u32 {
        while self
            .samples
            .front()
            .is_some_and(|(time, _)| now.saturating_duration_since(*time) >= QUEUE_RTT_WINDOW)
        {
            self.samples.pop_front();
        }
        self.samples.push_back((now, rtt_us));

        let minimum_us = self
            .samples
            .iter()
            .map(|(_, sample)| *sample)
            .min()
            .unwrap_or(rtt_us);
        let baseline_us = match self.baseline_us {
            Some(previous) if minimum_us > previous => {
                previous + (minimum_us - previous).div_ceil(8)
            }
            _ => minimum_us,
        };
        self.baseline_us = Some(baseline_us);
        baseline_us
    }

    fn max_queue_delay_us(&self, rttvar_us: u32) -> u32 {
        let baseline_us = self.baseline_us.unwrap_or(0);
        baseline_us
            .saturating_mul(QUEUE_RTT_MULTIPLIER)
            .saturating_add(rttvar_us.saturating_mul(4))
            .max(MIN_QUEUE_DELAY_US)
    }

    #[cfg(test)]
    fn record(&mut self, now: Instant, rtt_us: u32) -> u32 {
        self.record_baseline(now, rtt_us);
        self.max_queue_delay_us(0)
    }
}

struct PingIntervalController {
    throughput: Arc<Throughput>,
    loss_counter: Arc<AtomicU32>,

    #[cfg(test)]
    interval: crate::foundation::time::Interval,
    max_interval: Duration,

    logic_time: u64,
    last_send_logic_time: u64,
    last_send_instant: Option<Instant>,

    backoff_idx: i32,
    max_backoff_idx: i32,

    last_throughput: Throughput,
}

impl std::fmt::Debug for PingIntervalController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PingIntervalController")
            .field("throughput", &self.throughput)
            .field("loss_counter", &self.loss_counter)
            .field("logic_time", &self.logic_time)
            .field("last_send_logic_time", &self.last_send_logic_time)
            .field("backoff_idx", &self.backoff_idx)
            .field("max_backoff_idx", &self.max_backoff_idx)
            .field("max_interval", &self.max_interval)
            .field("last_throughput", &self.last_throughput)
            .finish()
    }
}

impl PingIntervalController {
    fn new(
        throughput: Arc<Throughput>,
        loss_counter: Arc<AtomicU32>,
        max_interval: Duration,
    ) -> Self {
        let last_throughput = (*throughput).clone();

        Self {
            throughput,
            loss_counter,
            #[cfg(test)]
            interval: crate::foundation::time::interval(Duration::from_secs(1)),
            max_interval,
            logic_time: 0,
            last_send_logic_time: 0,
            last_send_instant: None,

            backoff_idx: 0,
            max_backoff_idx: 5,

            last_throughput,
        }
    }

    #[cfg(test)]
    async fn tick(&mut self) {
        self.interval.tick().await;
        self.logic_time += 1;
    }

    /// 按当前退避窗口自适应睡眠，减少空闲连接每秒唤醒的定时器开销；
    /// 若上一次探测耗时已覆盖目标间隔，则立即发送下一轮探测以保持原有的故障收敛速度。
    async fn wait_next_ping(
        &mut self,
        fast_ping: &AtomicBool,
        data_active: &AtomicBool,
        in_probation: bool,
        base_max_interval: Duration,
    ) {
        let effective_max_interval = || {
            if fast_ping.load(Ordering::Relaxed) || in_probation {
                Duration::from_secs(1)
            } else if data_active.load(Ordering::Relaxed) {
                base_max_interval.min(ACTIVE_SINGLE_CONN_MAX_PING_INTERVAL)
            } else {
                base_max_interval
            }
        };
        let Some(last_send) = self.last_send_instant else {
            self.logic_time = self.logic_time.saturating_add(1);
            self.max_interval = effective_max_interval();
            let _ = self.should_send_ping();
            self.last_send_instant = Some(Instant::now());
            return;
        };

        if in_probation {
            if let Some(remaining) = PROBATION_PROBE_INTERVAL.checked_sub(last_send.elapsed()) {
                crate::foundation::time::sleep(remaining).await;
            }
            self.backoff_idx = 0;
            self.last_throughput = (*self.throughput).clone();
            self.last_send_instant = Some(Instant::now());
            return;
        }

        loop {
            self.max_interval = effective_max_interval();
            let active = data_active.load(Ordering::Relaxed);
            let target_interval = if fast_ping.load(Ordering::Relaxed)
                || in_probation
                || self.loss_counter.load(Ordering::Relaxed) > 0
                || (self.tx_increase() && !self.rx_increase())
            {
                Duration::from_secs(1)
            } else {
                Duration::from_secs(1 << self.backoff_idx).min(self.max_interval)
            };

            let elapsed = last_send.elapsed();
            if elapsed < target_interval {
                let remaining = target_interval - elapsed;
                // 有活跃数据流时以 1s 粒度醒来检查单向发包无回包（黑洞），空闲连接维持 2s 粒度。
                let chunk = if active {
                    Duration::from_secs(1)
                } else {
                    Duration::from_secs(2)
                };
                crate::foundation::time::sleep(remaining.min(chunk)).await;
            }

            let elapsed_secs = last_send.elapsed().as_secs();
            self.logic_time = self.last_send_logic_time.saturating_add(elapsed_secs);
            if self.should_send_ping() {
                self.last_send_instant = Some(Instant::now());
                return;
            }
        }
    }

    fn tx_increase(&self) -> bool {
        self.throughput.tx_packets() > self.last_throughput.tx_packets()
    }

    fn rx_increase(&self) -> bool {
        self.throughput.rx_packets() > self.last_throughput.rx_packets()
    }

    fn should_send_ping(&mut self) -> bool {
        if self.loss_counter.load(Ordering::Relaxed) > 0 {
            self.backoff_idx = 0;
        } else if self.tx_increase() && !self.rx_increase() {
            // 只有发送计数增长时，提高探测频率。
            self.backoff_idx = 0;
        }

        self.last_throughput = (*self.throughput).clone();

        let send_interval = Duration::from_secs(1 << self.backoff_idx).min(self.max_interval);
        if Duration::from_secs(self.logic_time - self.last_send_logic_time) < send_interval {
            return false;
        }

        self.backoff_idx = std::cmp::min(self.backoff_idx + 1, self.max_backoff_idx);

        // 错开两端的保活探测时间。
        if self.backoff_idx > self.max_backoff_idx - 2 && rng().random_bool(0.2) {
            self.backoff_idx -= 1;
        }

        self.last_send_logic_time = self.logic_time;
        true
    }
}

pub struct PeerConnPinger {
    pub(super) fast_ping: Arc<AtomicBool>,
    pub(super) data_active: Arc<AtomicBool>,
    pub(super) my_peer_id: PeerId,
    pub(super) peer_id: PeerId,
    pub(super) sink: MpscTunnelSender,
    pub(super) ctrl_sender: broadcast::Sender<(ZCPacket, Instant)>,
    pub(super) latency_stats: Arc<WindowLatency>,
    pub(super) link_quality: Arc<LinkQuality>,
    pub(super) loss_rate_stats: Arc<AtomicU32>,
    pub(super) throughput_stats: Arc<Throughput>,
    pub(super) traffic: Arc<PeerTraffic>,
    pub(super) network_name: String,
    pub(super) liveness: PeerConnLiveness,
    pub(super) max_interval: Duration,
}

impl std::fmt::Debug for PeerConnPinger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerConnPinger")
            .field("my_peer_id", &self.my_peer_id)
            .field("peer_id", &self.peer_id)
            .finish()
    }
}

impl PeerConnPinger {
    fn new_ping_packet(my_node_id: PeerId, peer_id: PeerId, seq: u32) -> ZCPacket {
        let mut packet = ZCPacket::new_with_payload(&seq.to_le_bytes());
        packet.fill_peer_manager_hdr(my_node_id, peer_id, PacketType::Ping as u8);
        packet
    }

    fn adaptive_timeout(&self, consec_losses: u32) -> Duration {
        let srtt = self.link_quality.srtt_us();
        // 正常稳态（尚未丢包）保持 2s–4s 宽松超时，避免偶发抖动误判；
        // 已发生连续超时后再收紧确认下限到 1s–3s，把静默黑洞断连耗时从 ~10s 压到 ~6s。
        let (min_timeout, max_timeout) = if consec_losses > 0 {
            (Duration::from_secs(1), Duration::from_secs(3))
        } else {
            (Duration::from_secs(2), Duration::from_secs(4))
        };
        if srtt == 0 {
            return min_timeout;
        }
        let rttvar = self.link_quality.rttvar_us();
        let timeout_us = u64::from(srtt)
            .saturating_mul(4)
            .saturating_add(u64::from(rttvar).saturating_mul(4));
        Duration::from_micros(timeout_us).clamp(min_timeout, max_timeout)
    }

    fn parse_pong_seq(packet: &ZCPacket) -> Option<u32> {
        let payload = packet.payload();
        let seq_buf: [u8; 4] = payload.get(0..4)?.try_into().ok()?;
        Some(u32::from_le_bytes(seq_buf))
    }

    fn record_measured_rtt(
        &self,
        rtt_us: u32,
        now: Instant,
        queue_delay_estimate: &mut QueueDelayEstimate,
    ) {
        self.latency_stats.record_latency(rtt_us);
        let baseline_min_us = queue_delay_estimate.record_baseline(now, rtt_us);
        let rttvar_us = self.link_quality.record_rtt_sample(rtt_us, baseline_min_us);
        let max_delay_us = queue_delay_estimate.max_queue_delay_us(rttvar_us);
        self.sink.set_max_queue_delay_us(max_delay_us);
    }

    /// 在发出新一轮探测前排空等待期间到达的迟到 Pong，按其真实到达时间戳补记 RTT，
    /// 防止缓冲中的旧 Pong 在下一轮被误判为跨休眠期的数秒级 RTT 级联膨胀。
    fn drain_stale_pongs(
        &self,
        receiver: &mut broadcast::Receiver<(ZCPacket, Instant)>,
        recent_probes: &mut VecDeque<(u32, Instant)>,
        queue_delay_estimate: &mut QueueDelayEstimate,
    ) {
        loop {
            match receiver.try_recv() {
                Ok((p, received_at)) => {
                    if let Some(resp_seq) = Self::parse_pong_seq(&p)
                        && let Some(pos) = recent_probes.iter().position(|(s, _)| *s == resp_seq)
                    {
                        let (_, sent_at) = recent_probes.remove(pos).expect("valid index");
                        let rtt_us = received_at
                            .saturating_duration_since(sent_at)
                            .as_micros()
                            .min(u128::from(u32::MAX)) as u32;
                        self.record_measured_rtt(rtt_us, received_at, queue_delay_estimate);
                    }
                }
                Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
                Err(
                    broadcast::error::TryRecvError::Empty | broadcast::error::TryRecvError::Closed,
                ) => break,
            }
        }
    }

    async fn do_pingpong_once(
        &self,
        receiver: &mut broadcast::Receiver<(ZCPacket, Instant)>,
        recent_probes: &mut VecDeque<(u32, Instant)>,
        seq: u32,
        liveness_token: Option<u8>,
        consec_losses: u32,
    ) -> Result<PingResponse, Error> {
        let now = Instant::now();
        if recent_probes.len() >= RECENT_PROBE_RING_SIZE {
            recent_probes.pop_front();
        }
        recent_probes.push_back((seq, now));

        // 探测附带序号，以便更准确地计算延迟。
        let req = Self::new_ping_packet(self.my_peer_id, self.peer_id, seq);
        let req_len = req.buf_len() as u64;
        self.sink.send(req).await?;
        self.traffic.record_control_tx(&self.network_name, req_len);

        let wait_for_pong = async {
            loop {
                match receiver.recv().await {
                    Ok((p, received_at)) => {
                        let Some(resp_seq) = Self::parse_pong_seq(&p) else {
                            tracing::debug!("pingpong recv short packet, continue");
                            continue;
                        };
                        if resp_seq == seq {
                            recent_probes.retain(|(s, _)| *s != seq);
                            return Ok(PingResponse::Pong(
                                received_at.saturating_duration_since(now).as_micros(),
                            ));
                        }
                        if let Some(pos) = recent_probes.iter().position(|(s, _)| *s == resp_seq) {
                            let (_, sent_at) = recent_probes.remove(pos).expect("valid index");
                            return Ok(PingResponse::LatePong(
                                received_at.saturating_duration_since(sent_at).as_micros(),
                            ));
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(e) => {
                        return Err(Error::WaitRespError(format!(
                            "wait ping response error: {:?}",
                            e
                        )));
                    }
                }
            }
        };
        let resp = timeout(self.adaptive_timeout(consec_losses), async {
            if let Some(token) = liveness_token {
                tokio::select! {
                    ret = wait_for_pong => ret,
                    () = self.liveness.wait_for_echo(token) => Ok(PingResponse::LivenessEcho),
                }
            } else {
                wait_for_pong.await
            }
        })
        .await;

        tracing::trace!(?resp, "wait ping response done");

        match resp {
            Ok(inner) => inner,
            Err(_) => Err(Error::WaitRespError(
                "wait ping response timeout".to_owned(),
            )),
        }
    }

    pub async fn pingpong(&mut self) {
        let my_node_id = self.my_peer_id;

        // 精度为 1%（UI/CLI 展示用长窗）与 20 样本短窗（万分比，供实时选路与自适应 FEC）。
        let loss_rate_stats_1 = WindowLatency::new(100);
        let mut short_loss_stats = ShortLossWindow::default();
        // 连续丢失五次探测响应时断开连接。
        let loss_counter = Arc::new(AtomicU32::new(0));
        let mut controller = PingIntervalController::new(
            self.throughput_stats.clone(),
            loss_counter.clone(),
            self.max_interval,
        );

        let mut req_seq = 0u32;
        let mut queue_delay_estimate = QueueDelayEstimate::default();
        // 长驻订阅控制通道，避免晚到 Pong 被丢弃或触发无订阅者错误。
        let mut receiver = self.ctrl_sender.subscribe();
        let mut recent_probes = VecDeque::with_capacity(RECENT_PROBE_RING_SIZE);
        loop {
            controller
                .wait_next_ping(
                    &self.fast_ping,
                    &self.data_active,
                    self.link_quality.in_probation(),
                    self.max_interval,
                )
                .await;
            self.drain_stale_pongs(&mut receiver, &mut recent_probes, &mut queue_delay_estimate);
            tracing::debug!(
                "pingpong controller send pingpong task, seq: {}, node_id: {}",
                req_seq,
                my_node_id,
            );

            let prev_losses = loss_counter.load(Ordering::Relaxed);
            let liveness_token = (prev_losses > 0)
                .then(|| self.liveness.start_probe())
                .flatten();
            let ret = self
                .do_pingpong_once(
                    &mut receiver,
                    &mut recent_probes,
                    req_seq,
                    liveness_token,
                    prev_losses,
                )
                .await;
            req_seq = req_seq.wrapping_add(1);

            if let Ok(response) = &ret {
                match response {
                    PingResponse::Pong(lat) | PingResponse::LatePong(lat) => {
                        let rtt_us = (*lat).min(u128::from(u32::MAX)) as u32;
                        self.record_measured_rtt(rtt_us, Instant::now(), &mut queue_delay_estimate);
                    }
                    PingResponse::LivenessEcho => {}
                }
                if let Some(token) = liveness_token {
                    self.liveness.finish_probe(token);
                }
                loss_rate_stats_1.record_latency(0);
                short_loss_stats.record(false);
                loss_counter.store(0, Ordering::Relaxed);
                self.link_quality
                    .on_probation_pong(short_loss_stats.loss_bps(), PROBATION_CLEAN_LOSS_BPS);
            } else {
                loss_rate_stats_1.record_latency(1);
                short_loss_stats.record(true);
                loss_counter.fetch_add(1, Ordering::Relaxed);
                self.link_quality
                    .reset_probation_if_active(FLAP_PROBATION_PROBES);
            }

            let consec_losses = loss_counter.load(Ordering::Relaxed);
            let short_loss_bps = short_loss_stats.loss_bps();
            self.link_quality
                .record_loss_state(consec_losses, short_loss_bps);

            let loss_rate_1: f64 = loss_rate_stats_1.get_latency_us();

            tracing::trace!(
                ?ret,
                ?self,
                ?loss_rate_1,
                "pingpong task recv pingpong_once result"
            );

            tracing::debug!(
                "loss_counter: {:?}, loss_rate_1: {}, node_id: {}",
                loss_counter,
                loss_rate_1,
                my_node_id
            );

            if consec_losses >= 5 {
                tracing::warn!(
                    ?ret,
                    ?self,
                    ?loss_rate_1,
                    ?loss_counter,
                    "too many consecutive pingpong failures, closing the connection",
                );
                break;
            }

            self.loss_rate_stats
                .store((loss_rate_1 * 100.0) as u32, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use futures::{SinkExt, StreamExt};

    use super::*;
    use crate::{
        packet::PacketType,
        peers::conn::peer_conn_liveness::PeerConnLiveness,
        peers::test_support::TestPeerConfig,
        tunnel::{
            Tunnel, filter::TunnelWithFilter, mpsc::MpscTunnel, ring::create_ring_tunnel_pair,
        },
    };

    #[test]
    fn queue_delay_uses_recent_minimum_and_adapts_upward_gradually() {
        let start = Instant::now();
        let mut estimate = QueueDelayEstimate::default();
        assert_eq!(estimate.record(start, 90_000), 180_000);
        assert_eq!(
            estimate.record(start + Duration::from_secs(1), 400_000),
            180_000
        );
        assert_eq!(estimate.record(start + QUEUE_RTT_WINDOW, 400_000), 257_500);
        assert_eq!(
            estimate.record(start + QUEUE_RTT_WINDOW + Duration::from_secs(1), 10_000),
            MIN_QUEUE_DELAY_US
        );
    }
    #[tokio::test]
    async fn pong_latency_includes_waiting_for_send_queue_capacity() {
        use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};

        let (left, right) = create_ring_socket_pair(1);
        let tunnel = MpscTunnel::new(RingTunnel::new(left, None), None);
        let remote = RingTunnel::new(right, None);
        let (mut stream, _sink) = remote.split();
        let sender = tunnel.get_sink();
        // 保持接收端不读取，填满底层环和 MPSC 队列。
        assert!(
            timeout(Duration::from_millis(10), async {
                loop {
                    sender
                        .send(ZCPacket::new_with_payload(b"queued business"))
                        .await
                        .unwrap();
                }
            })
            .await
            .is_err()
        );

        let (ctrl_sender, mut receiver) = broadcast::channel(16);
        let pinger = PeerConnPinger {
            my_peer_id: 1,
            peer_id: 2,
            sink: sender,
            ctrl_sender: ctrl_sender.clone(),
            latency_stats: Arc::new(WindowLatency::new(15)),
            link_quality: Arc::new(LinkQuality::new()),
            loss_rate_stats: Arc::new(AtomicU32::new(0)),
            throughput_stats: Arc::new(Throughput::new()),
            traffic: TestPeerConfig::default().build().traffic,
            network_name: "test".to_owned(),
            liveness: PeerConnLiveness::new(),
            max_interval: Duration::from_secs(1),
            fast_ping: Arc::default(),
            data_active: Arc::default(),
        };
        let mut recent_probes = VecDeque::new();
        let probe = pinger.do_pingpong_once(&mut receiver, &mut recent_probes, 1, None, 0);
        tokio::pin!(probe);
        assert!(
            timeout(Duration::from_millis(50), &mut probe)
                .await
                .is_err()
        );
        let reply = tokio::spawn(async move {
            while let Some(Ok(packet)) = stream.next().await {
                if packet.peer_manager_header().unwrap().packet_type == PacketType::Ping as u8 {
                    ctrl_sender.send((packet, Instant::now())).unwrap();
                    return;
                }
            }
            panic!("queued Ping was not delivered");
        });
        let PingResponse::Pong(rtt) = timeout(Duration::from_secs(1), probe)
            .await
            .unwrap()
            .unwrap()
        else {
            panic!("expected a measured Pong");
        };
        assert!(rtt >= 50_000, "send queue wait was excluded: {rtt} us");
        reply.await.unwrap();
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn one_second_limit_disables_ping_backoff() {
        let mut controller = PingIntervalController::new(
            Arc::new(Throughput::new()),
            Arc::new(AtomicU32::new(0)),
            Duration::from_secs(1),
        );

        let started_at = tokio::time::Instant::now();
        for second in 0..100 {
            controller.tick().await;
            assert_eq!(started_at.elapsed(), Duration::from_secs(second));
            assert!(controller.should_send_ping());
            assert!(!controller.should_send_ping());
        }
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn ping_backoff_respects_non_power_of_two_limit() {
        let mut controller = PingIntervalController::new(
            Arc::new(Throughput::new()),
            Arc::new(AtomicU32::new(0)),
            Duration::from_secs(3),
        );

        for tick in 1..=100 {
            controller.tick().await;
            assert_eq!(controller.should_send_ping(), tick == 1 || tick % 3 == 0);
        }
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn default_limit_preserves_backoff_and_loss_retries() {
        let loss_counter = Arc::new(AtomicU32::new(0));
        let mut controller = PingIntervalController::new(
            Arc::new(Throughput::new()),
            loss_counter.clone(),
            Duration::from_secs(32),
        );

        for second in 1..=14 {
            controller.tick().await;
            assert_eq!(controller.should_send_ping(), matches!(second, 1 | 3 | 7));
        }

        loss_counter.store(1, Ordering::Relaxed);
        for _ in 0..3 {
            controller.tick().await;
            assert!(controller.should_send_ping());
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ingress_traffic_does_not_mask_failed_round_trips() {
        let (local_tunnel, _remote_tunnel) = create_ring_tunnel_pair();
        let tunnel = MpscTunnel::new(local_tunnel, None);
        let (ctrl_sender, _) = broadcast::channel(16);
        let throughput = Arc::new(Throughput::new());
        let mut pinger = PeerConnPinger {
            my_peer_id: 1,
            peer_id: 2,
            sink: tunnel.get_sink(),
            ctrl_sender,
            latency_stats: Arc::new(WindowLatency::new(15)),
            link_quality: Arc::new(LinkQuality::new()),
            loss_rate_stats: Arc::new(AtomicU32::new(0)),
            throughput_stats: throughput.clone(),
            traffic: TestPeerConfig::default().build().traffic,
            network_name: "test".to_owned(),
            liveness: PeerConnLiveness::new(),
            max_interval: Duration::from_secs(32),
            fast_ping: Arc::default(),
            data_active: Arc::default(),
        };

        let ingress = tokio::spawn(async move {
            loop {
                crate::foundation::time::sleep(Duration::from_millis(100)).await;
                throughput.record_rx_bytes(1);
            }
        });

        let result = timeout(Duration::from_secs(12), pinger.pingpong()).await;
        ingress.abort();

        assert!(
            result.is_ok(),
            "unrelated ingress traffic kept a failed round-trip alive"
        );
    }

    #[cfg_attr(
        not(target_os = "wasi"),
        tokio::test(flavor = "multi_thread", worker_threads = 2)
    )]
    #[cfg_attr(target_os = "wasi", tokio::test)]
    async fn echoed_business_traffic_keeps_connection_alive_when_pongs_are_lost() {
        let local_liveness = PeerConnLiveness::new();
        let remote_liveness = PeerConnLiveness::new();
        local_liveness.set_enabled(true);
        remote_liveness.set_enabled(true);

        let (local_transport, remote_transport) = create_ring_tunnel_pair();
        let local_transport = TunnelWithFilter::new(local_transport, local_liveness.clone());
        let mut local_tunnel = MpscTunnel::new(local_transport, None);
        let mut local_stream = local_tunnel.get_stream();
        let local_reader =
            tokio::spawn(async move { while local_stream.next().await.is_some() {} });

        let remote_transport = TunnelWithFilter::new(remote_transport, remote_liveness);
        let (mut remote_stream, mut remote_sink) = remote_transport.split();
        let remote = tokio::spawn(async move {
            while let Some(Ok(_packet)) = remote_stream.next().await {
                let mut reply = ZCPacket::new_with_payload(b"business traffic");
                reply.fill_peer_manager_hdr(2, 1, PacketType::Data as u8);
                remote_sink.send(reply).await.unwrap();
            }
        });

        let (ctrl_sender, _) = broadcast::channel(16);
        let mut pinger = PeerConnPinger {
            my_peer_id: 1,
            peer_id: 2,
            sink: local_tunnel.get_sink(),
            ctrl_sender,
            latency_stats: Arc::new(WindowLatency::new(15)),
            link_quality: Arc::new(LinkQuality::new()),
            loss_rate_stats: Arc::new(AtomicU32::new(0)),
            throughput_stats: Arc::new(Throughput::new()),
            traffic: TestPeerConfig::default().build().traffic,
            network_name: "test".to_owned(),
            liveness: local_liveness,
            max_interval: Duration::from_secs(32),
            fast_ping: Arc::default(),
            data_active: Arc::default(),
        };

        let result = timeout(Duration::from_secs(12), pinger.pingpong()).await;
        remote.abort();
        local_reader.abort();

        assert!(
            result.is_err(),
            "matching business-packet echoes did not keep the connection alive"
        );
    }

    #[test]
    fn short_loss_window_avoids_100_percent_spike_on_single_initial_drop() {
        let mut window = ShortLossWindow::default();
        window.record(true);
        // 1/20 = 5% (500 bps), never 100% (10_000 bps).
        assert_eq!(window.loss_bps(), 500);
        window.record(true);
        assert_eq!(window.loss_bps(), 1_000);
        for _ in 0..SHORT_LOSS_WINDOW_SIZE {
            window.record(false);
        }
        assert_eq!(window.loss_bps(), 0);
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn duplicate_pong_is_ignored_and_drain_uses_arrival_timestamp() {
        let (local_transport, remote_transport) = create_ring_tunnel_pair();
        let local_tunnel = MpscTunnel::new(local_transport, None);
        let (mut remote_stream, _remote_sink) = remote_transport.split();
        let _drain_remote =
            tokio::spawn(async move { while remote_stream.next().await.is_some() {} });

        let (ctrl_sender, mut receiver) = broadcast::channel(16);
        let pinger = PeerConnPinger {
            my_peer_id: 1,
            peer_id: 2,
            sink: local_tunnel.get_sink(),
            ctrl_sender: ctrl_sender.clone(),
            latency_stats: Arc::new(WindowLatency::new(15)),
            link_quality: Arc::new(LinkQuality::new()),
            loss_rate_stats: Arc::new(AtomicU32::new(0)),
            throughput_stats: Arc::new(Throughput::new()),
            traffic: TestPeerConfig::default().build().traffic,
            network_name: "test".to_owned(),
            liveness: PeerConnLiveness::new(),
            max_interval: Duration::from_secs(32),
            fast_ping: Arc::default(),
            data_active: Arc::default(),
        };

        let mut recent_probes = VecDeque::with_capacity(RECENT_PROBE_RING_SIZE);
        let mut qde = QueueDelayEstimate::default();

        // 1) Normal probe seq=10 matched and removed from recent_probes.
        let t0 = Instant::now();
        let mut pong10 = ZCPacket::new_with_payload(&10u32.to_le_bytes());
        pong10.fill_peer_manager_hdr(2, 1, PacketType::Pong as u8);
        ctrl_sender
            .send((pong10.clone(), t0 + Duration::from_millis(25)))
            .unwrap();
        let resp = pinger
            .do_pingpong_once(&mut receiver, &mut recent_probes, 10, None, 0)
            .await
            .unwrap();
        assert!(matches!(resp, PingResponse::Pong(25_000)));
        assert!(recent_probes.is_empty());

        // 2) Duplicate Pong(10) arriving during probe seq=11 must not satisfy seq=11.
        let t1 = Instant::now();
        ctrl_sender
            .send((pong10, t1 + Duration::from_millis(5)))
            .unwrap();
        let mut pong11 = ZCPacket::new_with_payload(&11u32.to_le_bytes());
        pong11.fill_peer_manager_hdr(2, 1, PacketType::Pong as u8);
        ctrl_sender
            .send((pong11, t1 + Duration::from_millis(30)))
            .unwrap();
        let resp = pinger
            .do_pingpong_once(&mut receiver, &mut recent_probes, 11, None, 0)
            .await
            .unwrap();
        assert!(matches!(resp, PingResponse::Pong(30_000)));

        // 3) Buffered Pong arriving during long sleep uses its arrival timestamp, not elapsed sleep.
        let sent_at = Instant::now();
        recent_probes.push_back((12, sent_at));
        let mut pong12 = ZCPacket::new_with_payload(&12u32.to_le_bytes());
        pong12.fill_peer_manager_hdr(2, 1, PacketType::Pong as u8);
        ctrl_sender
            .send((pong12, sent_at + Duration::from_millis(18)))
            .unwrap();
        tokio::time::advance(Duration::from_secs(10)).await;
        pinger.drain_stale_pongs(&mut receiver, &mut recent_probes, &mut qde);
        assert!(recent_probes.is_empty());
        assert_eq!(pinger.link_quality.srtt_us(), 18_000);
        // 正常稳态保持 2s 下限，发生连续丢包后收紧至 1s 下限。
        assert_eq!(pinger.adaptive_timeout(0), Duration::from_secs(2));
        assert_eq!(pinger.adaptive_timeout(1), Duration::from_secs(1));
    }
}
