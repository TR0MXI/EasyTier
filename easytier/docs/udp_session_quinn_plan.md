# 原生 UDP 打洞与 quinn-udp 会话接入计划

设计基线为 EasyTier `786b08be` 和工作区锁定的 `quinn-udp 0.5.16`。目标是让原生宿主的 `udp://` 握手与数据收发受益于批处理，同时保留主动探测对源地址、网卡、目标端口和发送间隔的控制。对端继续使用现有 RPC、HolePunch、SYN、SACK、连接 ID 和数据报编码。无需为出口网卡索引修改 quinn-udp。

## 收发边界

| 操作 | 由谁执行 | 需要延续的状态 |
|---|---|---|
| STUN、端口映射、候选 socket 探测、监听端按请求发探测包 | 原有打洞与宿主代码。IPv6 仍逐包传源地址与接口索引，沿用指定源失败后的默认源重试 | 本地端口、映射租约、事务 ID、候选地址列表、实际观测到的地址与探测节奏 |
| EasyTier 首次及重发的 SYN、SACK | 会话层编码，在原 socket 上用 quinn-udp 单包发出 | 现有握手校验、超时和重传。握手收到有效 SACK 后以实际来源建立会话 |
| 已建立会话的 EasyTier Data | 会话层编码，原生宿主用 quinn-udp 发送。只在已有积压时合批 | 每包边界、会话内顺序、发送完成通知、背压和关闭行为 |
| 共享监听端口的接收 | 一个读循环读取并拆出原始数据报，再交给现有分类器 | 本地目的 IP、远端地址、独立缓冲区，以及 EasyTier、打洞、STUN、WireGuard、QUIC 的既有分流顺序 |

按调用方所发的报文选择入口。一个监听 socket 可以同时为既有会话发送 Data、回复新连接的 SACK、为另一 peer 发送带 ifindex 的探测包。IPv4 锥形 NAT 客户端也会在握手等待期间继续探测。采用全 socket 的“已打洞”开关会破坏这两种流程。[并行探测与握手](../../easytier-core/src/connectivity/hole_punch/udp/client.rs#L134) · [监听端 IPv6 探测](../../easytier-core/src/socket/udp/layer.rs#L1033)

## PR 1　把打洞命中的 socket 交给会话层

- IPv6 直连沿用绑定到 `[::]:0` 的发起端 socket。RPC 中的所有本机候选地址使用其端口，随后直接交给 `connect_with_socket`。保留 RPC 失败时仍尝试直连的行为。监听端在原端口发探测并接受 SYN。[IPv6 直连](../../easytier-core/src/connectivity/direct/mod.rs#L822)
- IPv4 候选数组沿用 `PunchedUdpSocket`。命中事务后先退出候选接收，再交付同一个 `Arc<Socket>`。保留各策略对信令地址和观测地址的选择，握手失败且策略决定继续时，将候选送回数组；上一个读任务必须已停止。保持已有监听记录、映射租约的生命周期。[候选命中](../../easytier-core/src/connectivity/hole_punch/udp/socket_array.rs#L106) · [重试](../../easytier-core/src/connectivity/hole_punch/udp/client.rs#L315)
- 双侧对称 NAT 服务端直接用命中的 socket 构造监听器，复用观察器和 pending listener 晋升逻辑。交接保留内核中已经排队的 SYN、原端口和后续探测的目标地址。[候选交接](../../easytier-core/src/connectivity/hole_punch/udp/server/mod.rs#L966) · [监听器组装](../../easytier-core/src/connectivity/hole_punch/udp/binding.rs#L267)
- 在这一步将打洞包紧跟 SYN、失败重新入池、取消和多候选并发写成回归测试。记录 bind 次数、socket 身份、活跃读任务数和最终会话端点。使用现有后端跑通，便于单独判断移交错误。

## PR 2　接入原生会话 I/O

- 在 `VirtualUdpSocket` 增加会话发送入口，使用现有逐包发送作为可移植默认实现。将 EasyTier SYN（含重发）、SACK（含重复 SYN 的应答）、`UdpSessionCodec::EasyTierData` 的发送导入该入口。普通 `send_to`、`send_to_with_meta` 继续服务打洞等调用方。共享发送循环中的 `Identity` 编码按原调用语义工作。原生 crate 直接依赖锁定版本的 quinn-udp，关闭 EasyTier 的 `quic` 特性时同样可用。各宿主须显式实现 `prepare_session`。Go/WASI 的宿主句柄绑定后即可用于会话，发送沿用默认的逐包实现。[宿主接口](../../easytier-core/src/socket/udp/virtual_socket.rs#L44) · [握手](../../easytier-core/src/socket/udp/layer.rs#L330) · [会话发送](../../easytier-core/src/socket/udp/session.rs#L835)
- 在创建会话接收任务前，于原 Tokio socket 上一次性初始化 `UdpSocketState`，使初始化错误能返回给创建方。监听端在发布监听器前完成，候选在读者交接时完成。维持设备绑定、NetNS、mark、VPN protect、端口独占和 Windows UDP reset 设置。纯探测、端口转发等 socket 按现有方式创建。[原生工厂](../src/socket/udp.rs#L164) · [接收任务创建](../../easytier-core/src/socket/udp/layer.rs#L90)
- 把接收适配和首次启用放在同一个变更中。`UdpSocketState::new` 会修改 socket 选项，Linux/Android 上还可能立即打开 UDP GRO。先保存既有 DF/PMTU 策略，在初始化后恢复并验证，涵盖失败或部分设置的情况。设置期间协调同 socket 的并发探测。若恢复失败，退出本次端点交接并清理该端点，避免交回具有未知配置的候选。
- 在已初始化的 socket 上统一接收。用 Tokio 可读就绪驱动 quinn 的 `recv`，按 `RecvMeta.len/stride` 恢复每个数据报，正确处理零长度、短尾段和超限，然后逐包交给分类器。按平台最大聚合尺寸设置有界缓冲，每个会话报文单独检查当前 8 KiB 上限。通用读接口保留原容量语义。Windows 单个超限数据报应丢弃并继续读。候选重新入池后，从同一个接收适配器继续读；已预读的数据按顺序留在 socket 所有的队列中。[接收契约](../../easytier-core/src/socket/udp/virtual_socket.rs#L26) · [会话分类](../../easytier-core/src/socket/udp/layer.rs#L488)
- 握手和第一版 Data 先用 `segment_size = None`。发送用 Tokio 可写就绪驱动 `try_send`，对 `WouldBlock` 等待后重试，其他错误沿用会话的单包通知和关闭语义。原生打洞发送仍可并发使用同一 socket；可写背压不能误触发“首选源不可用”的回退。
- 多出口验收要抓探测、SACK 和双向 Data。当前的 `src_ifindex` 只用于探测，现有 SACK 使用普通发送。复用 socket 保留本机端口，无法单独证明后续包走同一网卡。以现版本能连通的拓扑为对照。若发现通配监听的回复选错本地 IP，先验证用实际收到 SYN 的本地单播 `dst_ip` 作为该会话的 `Transmit.src_ip`，以同一地址回复重复 SYN 和发送 Data；明确区分“选源 IP”和“强制出接口”。若仍依赖后者，保留抓包作为该平台启用前的路由问题处理。[SYN 分发](../../easytier-core/src/socket/udp/layer.rs#L631) · [SACK 发送](../../easytier-core/src/socket/udp/layer.rs#L895)

## PR 3　为已建立连接加入批处理

- 从单个会话发送队列取首包，随后只取已经就绪的连续包。有单包立即发送。SYN、SACK 和原生探测照常直接发，维持现有时序。
- 单包复用现有缓冲。只有对端、发送元数据相同且长度符合 GSO 分段规则时才将已编码的独立数据报复制到连续缓冲。允许较短的最后一段；按单批字节预算、包数预算和当前 `max_gso_segments()` 截断。能力为 1 时仍使用 quinn 单包发送。
- 对已经成功提交的包逐个完成。只对可以确定尚未提交的包重试或降为单包，真实错误传回对应调用方并按现有方式关闭会话。测试 GSO 被内核拒绝、部分完成、背压中取消和并发关闭。保留原有每会话队列调度，确保繁忙 peer 不会占满监听端的处理预算。
- Apple 首版使用默认公开接口。`0.5.16` 的可选 `fast-apple-datapath` 将 `sendmsg_x` 的非负返回统一报告成功，调用方无法区分整批完成和只提交了前几包。Apple 私有批发单独评估，待能准确报告提交包数并通过对应应用分发要求后再考虑使用。Windows 先沿用默认接收卸载设置。

## PR 4　互通、性能与发布

| 验收 | 场景与通过条件 |
|---|---|
| 协议与实际连通性 | 旧发起端配新监听端、新发起端配旧监听端、新新、旧旧对照。覆盖无打洞直连、IPv4 锥形与对称组合、IPv6 单网卡多地址和双出口。重复建立并双向传数据；抓包核对 RPC 与控制包字段、源端口、源 IPv6、出口、SYN/SACK、连接 ID 和每个 UDP 数据报边界。分别记录探测抵达率、握手成功率和首个双向 Data 成功率。兼容旧节点涵盖现有本机 IPv6 控制报文里的 ifindex 字段。 |
| 共享端口和生命周期 | 同一端口已有流量时并发新打洞、新握手、STUN、WireGuard、QUIC。覆盖探测与握手交错、超时、重试、取消、会话关闭和监听退出。一次交接只存在一个读者，完成与关闭通知均可到达，预读数据和映射租约有明确归属。 |
| 平台与报文边界 | Linux/Android 覆盖 GSO/GRO 开关、NetNS、mark、VPN protect、小 MTU。Windows 覆盖 IPv4-only、双栈、超限后继续接收和 connection reset。macOS/iOS 验证公开接口及 DF。检查空包、恰好 8 KiB、超限后紧跟合法包、合计超过 8 KiB 的合法聚合，以及双栈接收的本地目的 IP。Go/WASI 回归默认实现。 |
| 性能 | 同提交原生基线、quinn 单包、quinn 批处理三组对照。在物理网络用完整 EasyTier 隧道跑单 peer、多 peer；覆盖 64/256/1200 B、混合包长、限速与饱和。报告交付吞吐、CPU/交付包、丢包、实际批大小、空载及带载 p50/p99 RTT。交错重复并报告轮间波动；按平台同时看收益与尾延迟。 |
| 启用与回退 | PR 1 可独立合入。PR 2/3 分别以接入前的提交构建 A/B 基线，原生宿主只维护一个 EasyTier 会话后端。先在有真实互通和性能结果的平台启用；异常时回退该平台的集成版本，原生打洞继续可用。便携宿主的默认实现继续承担其原有职责。 |

首轮 macOS IPv4 回环微基准以 `45434204` 的原生收发为基线。默认 quinn 适配在混合满载下从 290.07 提升到 340.82 kpps，每交付包 CPU 从 5.92 降至 5.12 µs；另一项带载测试的 64 B 探针 p99 从 83.04 增至 97.83 µs。正式 A/B 需要重建同提交基线，并同时报告这三项。

首个可交付里程碑是用同一已打洞 socket，在新旧节点之间完成双向数据传输，并核对目标平台的分片策略、源端口和数据报边界。第二个里程碑是在同一拓扑开启批处理后，验证吞吐或单位包 CPU 的改善可重复且超过基线波动。若同一拓扑出现可复现的建连率下降、交接丢包或报文边界错误，先修复再启用。若只出现小包尾延迟回退，分别测量单包与批量模式并缩小批预算，列出最终保留的吞吐收益和 p99 代价，供该平台发布决策。
