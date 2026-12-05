# easytier-core 重构实施计划

基线提交：`f176322f`。文中行号、行数和计数都取自该提交，执行时以当时的代码为准。

## 1. 目标与边界

目标是让 Core 满足三件事，并且不为此付出多余的抽象成本：

- **可维护**：模块依赖成为单向分层，改一个模块时能说清影响面。
- **可拓展**：新增宿主、新增网关服务、新增传输协议时，只在一处接线。
- **高性能**：逐包路径不因解耦增加分配和间接调用。

已确定的决策：

| 决策 | 结论 |
| --- | --- |
| 细粒度 feature | 保留，供体积受限的定制构建使用。只收拢条件编译的位置，不合并 feature。 |
| 管理面与 WASI 宿主拆出 Core | 要做（阶段五）。先拆管理面，再拆 WASI 宿主。 |
| 已拆出的三个 `libs` crate | 保留，不回并。 |
| `peers` / `connectivity` / `gateway` 拆 crate | 本计划不做，阶段二完成后按实测编译时间再议。 |

## 2. 设计规则

后续所有任务按这三条规则判断，评审时也以此为准。

1. **trait 只在三种情况下引入**：宿主接口；有两个及以上实现（含测试替身）；让两个同层模块互不引用。第三种情况下，实现写在装配根 `instance`，不写在被调用方。
2. **子 crate 只切在依赖图的顶端和底端**：依赖集合、编译目标或产物类型不同的部分才拆。中间层用模块边界加 CI 检查约束。
3. **逐包路径用静态分发或枚举，控制面可以用 `dyn`**。逐包路径上的例外必须有基准数据支持。

## 3. 现状审计

### 3.1 规模

`easytier-core/src` 非测试代码约 14 万行。各顶层模块行数：

| 模块 | 行数 | 模块 | 行数 |
| --- | ---: | --- | ---: |
| `peers` | 23849 | `rpc` | 2197 |
| `gateway` | 14799 | `packet` | 2042 |
| `connectivity` | 11700 | `foundation` | 1883 |
| `management` | 6032 | `listener` | 1774 |
| `wasi` | 5449 | `host` | 1612 |
| `tunnel` | 4595 | `events` | 166 |
| `socket` | 4360 | `process_runtime` | 142 |
| `config` | 3888 | | |
| `instance` | 3510 | | |

### 3.2 主要问题

**问题一：全部顶层模块处于同一个强连通分量。** 按 `use crate::…` 静态分析，任何一个模块都能经依赖链回到自己。trait 把调用方向理顺了，但实现块放在被调用方，模块级依赖仍然成环。需要消除的边如下，最后一列是对应任务。

| 依赖边 | 来源 | 任务 |
| --- | --- | --- |
| `peers → connectivity` | `peers/peer_manager/connectivity.rs:41–235` 为 `PeerManagerCore` 实现 8 个连接器 trait；`peers/admission.rs` 使用 `connectivity::protocol::raw` | 1.1 |
| `peers → gateway` | `peers/peer_manager/gateway.rs`（`PeerFilterRegistry`、`DatagramPeer`、`TcpProxyPeer`、`DhcpRouteSource`、`MagicDnsRouteSource`）；`peers/peer_manager/portal.rs`（`PortalNetwork`、`PortalPeerSession`） | 1.1 |
| `peers → listener` | `peers/admission.rs` 的 `PeerAcceptedTunnelHandler` | 1.1 |
| `connectivity → peers` | 只用到 `PeerConnId`（`peers/mod.rs:44`）和 `PeerConnectionOrigin`（`peers/mod.rs:49`，12 个文件） | 1.2 |
| `gateway → connectivity` | `gateway/proxy/service.rs`、`wrapped_transport_destination.rs`、`wrapped_transport/packet_plane.rs` 使用 `DirectConnectorHost`、`TcpHolePunchHost`、`protocol_uses_udp` | 1.3 |
| `rpc → connectivity` | `rpc/standalone.rs` 使用 `connectivity::protocol::raw::TunnelDialer` | 1.4 |
| `tunnel → peers` | `tunnel/mpsc.rs:22` 使用 `peers::traffic_metrics::{TrafficKind, traffic_kind}` | 1.5 |
| `connectivity ↔ process_runtime` | `connectivity/direct/mod.rs:31` 使用 `ProtectedTcpPortRegistry`；`process_runtime.rs` 使用 `connectivity::manual::*` | 1.6 |
| `foundation → wasi` | `foundation/time.rs:7,12` 转出 `crate::wasi::time` 的虚拟时钟 | 1.7 |
| `gateway → wasi` | `gateway/smoltcp/mod.rs:10` 为 `crate::wasi::time::Sleep` 实现 `StackTimer` | 1.7 |
| `tunnel → wasi` | `tunnel/encrypt/wasi_host.rs` 使用 `wasi::abi` 常量和 `wasi::imports::{crypto_aead_open, crypto_aead_seal}` | 1.8 |
| `instance → management` | `instance/manager.rs:23` 使用 `management::network_instance_running_info` | 1.9 |
| `packet → peers` | `packet/mod.rs:111` 的 `ZCPacket.peer_session: Option<Arc<PeerSession>>` | 1.11 |

模块内部还有四处环：`peers` 内 `attached ↔ peer_manager`、`conn ↔ context`；`gateway` 内 `proxy ↔ smoltcp`；`connectivity` 内 `manual ↔ protocol`。

**问题二：`peers` 内聚不足。**

- `PeerContext`（`peers/context.rs:503`）有 47 个方法，混合了身份、策略、凭证信任、限速、指标和事件，18 个文件依赖它。生产实现只有 `CorePeerContext`（713 行）和 `RuntimeConfigContext`（1441 行），测试替身必须实现全部方法。
- `PeerManagerCore`（`peers/peer_manager/mod.rs:368`）有 24 个字段，单个 `impl` 块（415–1436 行）里有 68 个 `pub`/`pub(crate)` 方法。
- `peers/route/ospf/mod.rs` 有 4124 行，包含五个职责不同的组件。

**问题三：入站数据面管线对每个包做了不必要的工作。** `peers/peer_manager/inbound.rs:323` 每包执行一次 `load_full()`；`:328` 的循环对每个过滤器 `await` 一个 `#[async_trait]` 方法，即每包每过滤器一次堆分配；`ospf/mod.rs:4121` 的 `impl PeerPacketFilter for PeerRoute {}` 是一个什么都不做却挂在管线上的过滤器。这一条来自代码阅读，没有做过性能剖析，阶段三开头要先验证。

**问题四：条件编译散落在装配代码里。** `instance/gateway.rs` 共 307 行，`cfg(feature)` 出现 68 次；`instance/mod.rs` 出现 38 次。字段、参数、语句分别带 `cfg`，新增一个可选服务要改多处，漏改只有在特定 feature 组合下才会暴露。CI 目前只对 `easytier` 包跑 `cargo hack --each-feature`，Core 自身的组合没有覆盖。

**问题五：管理面和 WASI 宿主住在 Core 里。** 两者合计约 1.1 万行，是依赖图的顶端，却被 `foundation`、`gateway`、`tunnel`、`instance` 反向引用。Core 因此要同时产出 `cdylib` 和 `rlib`，管理面的 feature 判断也渗进了 `config/toml/mod.rs`（29 处）、`config/api_input.rs`（12 处）、`peers/credential_manager.rs`（8 处）、`instance/manager.rs`（8 处）、`rpc/service_registry.rs`（7 处）等文件。

**问题六：个别 trait 没有存在理由。** `TcpProxyPeer`（`gateway/proxy/peer.rs`）只有一个实现，没有测试替身，仅作为 `gateway/proxy/tcp_proxy_service.rs` 的泛型约束出现（48、70、518、530、540、556 行）。`gateway → peers` 本来就是允许的方向，直接用 `PeerPacketIo` 即可。

### 3.3 不需要改的部分

- 宿主接口 trait（`SocketListener`、`VirtualUdpSocket` 等）各有十几个生产实现，是必要的抽象。
- `connectivity/peer.rs` 里的 `ManagedIpv6Lookup`、`ManualConnectorPeer`、`ConnectorRpcRegistry`、`DirectConnectorPeer`，以及 `gateway/vpn_portal/runtime/mod.rs` 里的 `PortalNetwork`、`PortalPeerSession` 都保留。它们让 `connectivity` 和 `vpn_portal` 不依赖 `peers`，符合规则一的第三种情况，要改的只是实现块的位置。
- `rpc/standalone.rs` 留在 Core。`StandAloneServer` 和 `StandAloneClient` 被 `easytier`（命令行、DNS 服务、STUN、套接字保护）和 `easytier-web` 当作通用独立 RPC 使用，不属于管理面。
- 三个 `libs` crate 位于依赖图底端，不依赖 Core，保留。

## 4. 目标分层

下层不得引用上层，同层带「∥」的模块互不引用。

```
外部    宿主（easytier、WASI 宿主 crate）    管理面 crate
          │                                    │
L6      instance（装配根，含 adapters）、process_runtime
L5      gateway
L4      listener
L3      peers ∥ connectivity
L2      rpc
L1      socket、tunnel、host、events
L0      foundation、config、packet
```

说明：

- `gateway` 可以依赖 `peers` 和 `listener`，不依赖 `connectivity`。
- `listener` 可以依赖 `connectivity::protocol` 和地址解析。
- L0、L1 各自组内的方向以任务 0.1 落下的层级表为准，按当时无环的方向固定。
- 跨 `peers` 与 `connectivity`、`peers` 与 `gateway` 的 trait 实现全部放在 `instance/adapters`。

## 5. 实施阶段

通用约定：

- 每个编号任务一个 PR。纯移动和行为变更不放在同一个 PR 里。
- 每个 PR 合入前通过第 6 节的验证命令。
- 分层发生变化时同步更新 `CONTEXT.md`。
- 新增公开项按仓库惯例写中文 Rustdoc（`lib.rs` 开启了 `deny(missing_docs)`）。

### 阶段零：护栏

先把检查和基线建好，后面每一步才有依据。

- [x] **0.1 分层检查脚本。** 新增 `script/check-core-layering.py`，解析 `easytier-core/src` 下的 `use crate::…` 和行内 `crate::…` 路径，排除测试文件和 `#[cfg(test)]` 模块，按第 4 节的层级表判定回边。同时新增白名单文件，登记 3.2 表中现有的回边。脚本在两种情况下失败：出现白名单以外的回边；白名单里的边已经不存在（必须同步删除，保证白名单只减不增）。
- [x] **0.2 接入 CI。** 在 `.github/workflows/test.yml` 的检查作业里运行该脚本。
- [x] **0.3 补数据面基准。** 现有忽略测试形式的基准有 `bench_txt_resolver`、`bench_proxy_ring_delivery`、`bench_udp_nat_forward`、`bench_smoltcp_echo`。按同样约定新增两项：入站管线（`process_peer_packet`，分别测 0、2、6 个过滤器）和网卡出站路径。在 `script/benchmark-core-libs.py` 中登记新指标。
- [x] **0.4 记录基线。** 记录以下数据并写进 PR 描述或仓库内的基线文件：全量测试结果；`script/benchmark-core-libs.py` 各指标；`cargo build -p easytier-core --timings` 的全量和增量编译时间；`script/build-wasi-core.sh` 产出的 WASM 体积；一个最小 feature 组合下 `easytier-core` 的体积。

完成标准：CI 中分层检查通过，白名单与 3.2 表一致，基线数据可查。

### 阶段一：消除回边

全部是移动代码和调整可见性，不改行为。按下面的顺序做，前面的任务风险最低。

- [x] **1.1 适配器实现上移到装配根。** 新建 `instance/adapters/`，把以下内容移入：
  - `peers/peer_manager/connectivity.rs` 中为 `PeerManagerCore` 实现的 `HolePunchTunnelSink`、`TcpHolePunchPeerSource`、`UdpHolePunchPeerSource`、`UdpHolePunchRpcSource`、`ConnectorRpcRegistry`、`ManagedIpv6Lookup`、`ManualConnectorPeer`、`DirectConnectorPeer`。
  - `peers/peer_manager/gateway.rs` 和 `peers/peer_manager/portal.rs` 中的全部实现块。
  - `peers/admission.rs` 的 `PeerAcceptedTunnelHandler` 整个类型。

  这些实现块直接读取的私有字段很少（`connectivity.rs` 读 `peers`、`foreign_network_client`、`context` 各一次，`portal.rs` 读 `runtime_config` 一次），在 `peers` 里补 `pub(crate)` 访问方法即可，不放宽字段可见性。
- [x] **1.2 连接标识下沉。** 把 `PeerConnId` 和 `PeerConnectionOrigin` 从 `peers/mod.rs` 移到 `config/mod.rs`，与 `PeerId`（`:61`）放在一起，更新 12 个文件的引用。
- [x] **1.3 宿主能力 trait 归位到 `host`。** 把 `ManualConnectorHost`（`connectivity/manual/mod.rs:105`）、`DirectConnectorHost`（`connectivity/direct/mod.rs:68`）、`TcpHolePunchHost`（`connectivity/hole_punch/tcp.rs:52`）移到 `host` 模块。把协议方案表函数（`connectivity/protocol/mod.rs` 的 `protocol_transport`、`protocol_uses_udp`、`protocol_port_offset`）移到 `tunnel`。动手前先确认这些函数不引用 `connectivity` 专有类型。外部 crate 中实现这些 trait 的位置同步更新导入路径。
- [x] **1.4 `TunnelDialer` 下沉到 `tunnel`。** trait 定义从 `connectivity/protocol/raw.rs:38` 移到 `tunnel`，具体拨号器留在 `connectivity`。`rpc/standalone.rs` 不移动。
- [x] **1.5 流量分类下沉到 `packet`。** 把 `TrafficKind`、`traffic_kind`、`is_relay_data_packet_type`（`peers/traffic_metrics.rs:187–207`）移到 `packet`，它们只依赖包类型。指标记录器留在 `peers`。
- [x] **1.6 端口保护注册表下沉。** 把 `ProtectedTcpPortRegistry` 和 `ProtectedTcpPortLease` 从 `process_runtime.rs` 移到 `socket`（TCP 相关位置）。`CoreProcessRuntime` 留在原处，成为只被 `instance` 及外部引用的顶层类型。使用方有 `connectivity/direct/mod.rs`、`gateway/proxy/service.rs`、`management/server.rs`、`wasi/runtime/mod.rs`。
- [x] **1.7 虚拟时钟归入 `foundation`。** 把 `wasi/time.rs`（320 行）移入 `foundation/time/`，保持原有的 `cfg(any(test, target_os = "wasi"))` 条件。`foundation/time.rs` 不再转出 `crate::wasi::time`；`gateway/smoltcp/mod.rs:10` 改为对 `foundation::time::Sleep` 实现 `StackTimer`。`enter_domain`、`clear_domain`、`next_deadline_millis` 由 WASI 运行时调用，阶段五时改为公开。
- [x] **1.8 加密卸载的宿主导入本地化。** 把 `crypto_aead_seal`、`crypto_aead_open` 的 `extern "C"` 声明和四个 ABI 常量（`AEAD_AES_128_GCM`、`AEAD_AES_256_GCM`、`AEAD_CHACHA20_POLY1305`、`HOST_CRYPTO_AUTH_FAILED`）移到 `tunnel/encrypt/wasi_host.rs`，`wasi::abi` 改为从这里引用，保持单一定义。不采用运行时注入函数指针的做法，那会在逐包加密路径上多一次间接调用。
- [x] **1.9 实例运行信息归入 `instance`。** 把 `network_instance_running_info`（`management/full/instance_info.rs:13`）移到 `instance`，保留原 feature 条件。它只读取 `CoreInstance`。
- [x] **1.10 删除 `TcpProxyPeer`。** `gateway/proxy/tcp_proxy_service.rs` 的泛型参数换成具体的 `PeerPacketIo`，删除 trait 和实现块。
- [x] **1.11 `ZCPacket` 不再引用 `PeerSession`。** 现状：中继路径在 `peers/relay_peer_map.rs:251,289` 把会话挂到包上，`PeerSessionTunnelFilter::before_send`（`peers/conn/peer_conn/mod.rs:148`）在连接写入端取出，只调用 `session.encrypt_payload(from, to, &mut data)`。序号必须在写入端分配，所以不能提前加密。方案：在 `packet` 中定义只有一个方法的 `pub(crate)` trait（包加密器），字段改为 `Option<Arc<dyn …>>`，`PeerSession` 在 `peers` 中实现它；`packet/mod.rs:471` 的批量传递逻辑不变。

  这是阶段一唯一触及逐包路径的任务，按规则三需要数据：`Arc<dyn>` 是胖指针，`ZCPacket` 会增大 8 字节，中继加密包多一次虚调用。验收时对比 `size_of::<ZCPacket>()` 和 0.3 的基准。如果有可测量的退化，这条边留在白名单并注明原因，不强行消除。
- [x] **1.12 清理模块内环。** 处理 `connectivity` 内 `manual ↔ protocol` 和 `gateway` 内 `proxy ↔ smoltcp`。把分层检查脚本扩展到这两个模块的二级子模块。

完成标准：白名单中除 1.11 可能保留的一条外全部清空；`management` 和 `wasi` 只被 `lib.rs` 引用；测试结果与基线一致；基准无退化。

### 阶段二：`peers` 内聚

- [x] **2.1 拆分 `PeerContext`。** 第一步只做分类：把 47 个方法归入「构建后不变的身份与策略」「凭证与信任密钥」「限速与指标」「事件」四组，把分类表附在 PR 里评审。第二步实现：不变的部分变成一个普通结构体快照，按 `Arc` 持有，不经 trait；其余按组拆成小 trait，事件直接用现有的 `CoreEventSink`。第三步逐个调整 18 个使用方，让每处只依赖用到的那一组。完成后测试替身只需实现相关的小 trait。
- [x] **2.2 拆分 `PeerManagerCore` 的方法。** 先做纯移动：把 68 个方法按职责分到已有子模块（`admission`、`inbound`、`outbound`、`maintenance` 等）各自的 `impl PeerManagerCore` 块。再看字段：如果一组方法只碰 24 个字段中固定的几个，把这组字段和方法提成独立的子结构体。第二步做不做取决于第一步之后的实际分布，不预设结果。
- [x] **2.3 拆分 `ospf/mod.rs`。** 按组件做纯移动：`SyncedRouteInfo`（303–1240 行）、`SyncRouteSession`（1344–1693）、`PeerRouteServiceImpl`（1694–2982）、`RouteSessionManager`（2989–3543）、`PeerRoute`（3617–4120）各成一个文件。
- [x] **2.4 消除 `peers` 内部的环。** `conn ↔ context`：`context.rs:40` 引用了 `conn::fec::PeerConnFecMetrics`，把该指标类型移到两者之下。`attached ↔ peer_manager`：先查清双向引用的具体符号再定方案。把分层检查扩展到 `peers` 的二级子模块。
- [x] **2.5 其余大文件。** `peers/foreign_network/mod.rs`（2020 行）和 `peers/conn/peer_conn/mod.rs`（1952 行）按职责拆分。`config/toml/mod.rs`（2190）、`connectivity/hole_punch/udp/server/mod.rs`（1822）、`gateway/dataplane/session.rs`（1795）优先级较低，有余力时处理。

完成标准：`PeerContext` 不再作为单一 trait 存在；`peers/peer_manager/mod.rs` 和 `ospf` 各文件不超过约 1000 行；`peers` 二级子模块无环；测试与基准不变。

阶段二完成后测一次增量编译时间。如果修改 `peers` 仍然导致明显的重编译等待，再评估把 `peers` 拆成 crate。

### 阶段三：入站管线

每一项单独提交、单独测基准，有收益才保留。

- [x] **3.1 先验证问题存在。** 用 0.3 的基准和一次真实流量下的性能剖析，确认管线循环在入站路径上的占比。如果占比在噪声范围内，本阶段只做 3.2，其余取消。
- [x] **3.2 移除空过滤器。** 删除 `ospf/mod.rs:4121` 的 `impl PeerPacketFilter for PeerRoute {}`，`add_route` 不再把路由注册进管线。
- [x] **3.3 管线快照按 worker 缓存。** `inbound.rs:323` 的每包 `load_full()` 改为每个数据面 worker 持有 `arc_swap::cache::Cache`，只在管线变更时刷新。
- [x] **3.4 过滤器增加同步预判。** 给 `PeerPacketFilter` 增加一个默认返回 `true` 的同步方法，根据包头判断是否关心该包。管线循环只对返回 `true` 的过滤器执行异步调用，未命中的过滤器不再产生装箱的 future。候选已实测并撤回：六个命中过滤器的成对中位耗时增加 15.53%，双实例 ring 未见收益。
- [x] **3.5 内置处理按包类型直接分发。** `NicPacketProcessor`（`peer_manager/mod.rs:258`）和 `PeerRpcPacketProcessor`（`:294`）不再作为 `dyn` 过滤器入队，由路由器按包类型直接调用。动手前先确认现有管线的优先级顺序，保证网关过滤器相对内置处理的先后关系不变。 候选通过注册优先级测试。与 3.3 交替实测六对，两个和六个过滤器的入站成对耗时中位数分别增加 19.09% 和 30.88%，已撤回直接分发并保留优先级测试。

完成标准：入站管线基准不低于基线；每项优化的前后数据记录在对应 PR 中。

### 阶段四：收拢条件编译

所有 feature 保留，名称和语义不变。目标是让 `cfg` 留在各服务自己的模块里，装配代码不再逐字段判断。

- [x] **4.1 整理 feature 说明。** 在 `easytier-core/Cargo.toml` 中为每个 feature 注明用途和依赖关系，列出需要长期支持的定制组合（至少包括默认组合、`--no-default-features`、`script/build-wasi-core.sh:16` 的 WASI 组合、CI 中的 `management-server` 组合）。
- [x] **4.2 每个可选服务提供停用实现。** 对 `wrapped-transport`、`proxy-smoltcp-stack`、`proxy-packet`、`proxy-cidr-monitor`、`dhcp-ipv4`/`dhcp-ipv6`、`vpn-portal`、`public-ipv6-provider`，在服务自己的模块里导出同名类型的两个版本：启用时是真实实现，停用时是零大小类型，`new`/`start`/`stop` 等方法为空且可内联。停用版本不得引入任何额外依赖。
- [x] **4.3 简化装配代码。** `GatewayRuntime`（`instance/gateway.rs`）的字段和 `new` 的参数不再带 `cfg`。`CoreConnectivityConfig`、`RunningListenerRegistry`、`PortalRuntimeConfig` 这些类型本来就无条件编译，直接无条件传入。`instance/mod.rs` 和 `instance/host.rs` 同样处理。
- [x] **4.4 扩大 CI 的 feature 覆盖。** 增加 `cargo hack check -p easytier-core --each-feature`，以及 4.1 列出的每个定制组合的 `cargo check`。目前没有跑过 Core 的逐 feature 检查，首次运行可能暴露已有的组合问题，先修复再接入 CI。
- [ ] **4.5 体积回归检查。** 对比 0.4 记录的最小组合体积和 WASM 体积，确认停用实现没有带来增长。

  2026-12-05 合入决定：macOS 体积对照未通过，按现状合入主线。测量结果见 `easytier/benches/README.md`。

完成标准：`instance/gateway.rs` 的 `cfg(feature)` 从 68 处降到 10 处以内；`instance/mod.rs` 明显减少；全部定制组合通过检查；体积不大于基线。

### 阶段五：拆出管理面和 WASI 宿主

放在最后做。阶段一清掉了对 `management` 和 `wasi` 的反向引用，阶段二稳定了 `peers` 的方法归属，这时确定对外接口才不会返工。

- [x] **5.1 试编译摸底。** 在临时分支上把 `management/` 和 `wasi/` 目录原样搬进新 crate 并编译，把报错分成三类并统计：需要公开的 crate 内部项；需要转发的 feature；残留的 Core 反向引用。结果决定后续任务的实际工作量，偏差大时回来修订本节。
- [x] **5.2 确定 Core 对管理面的接口。** 已知管理面和 WASI 运行时会用到的 crate 内部方法包括：`accepts_runtime_url`、`commit_runtime_config_under_operation`、`credential_manager`、`host_config`、`instance_id`、`instance_state_generation`、`node_snapshot`、`notify_credential_changed`、`prepare_port_forwards`、`update_runtime_config_under_operation`、`update_vpn_portal_clients`、`validate_runtime_config_capabilities`、`wait_for_instance_state_change`（按名称匹配得出，以 5.1 的结果为准）。逐个判断：语义完整的直接公开并写文档；只是内部步骤的，合并成一个语义完整的公开操作，不把半成品步骤暴露出去。
- [x] **5.3 划分 feature。** 影响 Core 自身数据结构的能力（如 `config-write`、`web-client`、`management-rpc` 在 `config`、`peers/credential_manager.rs`、`rpc/service_registry.rs`、`instance` 中控制的部分）继续作为 Core 的 feature。管理面 crate 定义自己的 `management`、`management-server` 等 feature，并转发到 Core 的对应能力。`easytier` 等使用方的 feature 名称尽量保持不变。
- [x] **5.4 创建管理面 crate。** 新建 `easytier-management`（名称可议），移入 `easytier-core/src/management`。`instance::manager` 中的 `InstanceManager` 等类型留在 Core，由管理面 crate 引用。更新 `easytier`（`web_client`、`instance/factory`、`rpc_service`、`common/config`、测试）、`easytier-web`、`easytier-gui/src-tauri`、`easytier-contrib/easytier-ffi` 的导入。
- [x] **5.5 解开管理面里的 WASI 条件。** `management/mod.rs` 里有多处 `target_os = "wasi"` 判断，并以 `pub(crate)` 向 `wasi` 导出 `ManagementRpcForwarder`、`WebClientBackend`、`register_bound_management_rpc`、`register_forwarded_instance_management_rpc`。把这些改成管理面 crate 的公开接口，用 feature 而不是目标平台控制。
- [x] **5.6 创建 WASI 宿主 crate。** 新建 `cdylib` crate，依赖 Core 和管理面 crate，移入 `easytier-core/src/wasi`（`time` 已在 1.7 移走）。仅测试使用的 `runtime_driver`、`schema`、`wire`、`logger` 随 crate 一起移动。
- [x] **5.7 Core 回到纯 `rlib`。** 从 `easytier-core/Cargo.toml` 的 `crate-type` 中去掉 `cdylib`，删除 `wasi-crypto-offload` 以外只为 WASI 宿主存在的 feature（以 5.1 的结果为准）。
- [x] **5.8 更新构建和 CI。** `script/build-wasi-core.sh` 改为构建新 crate，并把产物复制为原来的 `easytier_core.wasm`，`easytier-go` 和 `easytier-js` 不受影响。`.github/workflows/test.yml` 中的 WASI 检查和 `management` 测试命令改到新 crate。

完成标准：Core 源码中没有 `management` 和 `wasi` 模块；Core 只产出 `rlib`；WASM 产物的导出符号与拆分前一致（用 `wasm-objdump -x` 或等价工具对比）；全部使用方编译并通过测试。

## 6. 验证命令

每个 PR 合入前在本地或 CI 通过：

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --features full --all -- -D warnings
cargo hack check --package easytier --each-feature --exclude-features macos-ne
cargo test -p easytier-management --no-default-features --features management-server --lib
cargo check --package easytier-wasi --lib --target wasm32-wasip1 \
  --features management-rpc,proxy-smoltcp-stack,ring-crypto,wasi-crypto-offload
python3 script/check-core-layering.py        # 阶段零之后
```

另外：

- 全量测试按 CI 现有的 nextest 流程执行。
- 触及数据面的任务（1.5、1.11、阶段三全部、4.2）用 `script/benchmark-core-libs.py` 对比改动前后的测试二进制。
- 阶段四和阶段五完成时重新测量体积并与 0.4 的基线对比。
- 阶段五之后，上面第 4、5 条命令的包名随新 crate 调整。

## 7. 执行顺序

```
阶段零 ──▶ 阶段一 ──┬──▶ 阶段二 ──┐
                    ├──▶ 阶段三 ──┼──▶ 阶段五
                    └──▶ 阶段四 ──┘
```

- 阶段零和阶段一是其余工作的前提。
- 阶段二、三、四互不依赖，可以并行或任意排序。建议先做阶段四：它改动面最集中，而且能提前把 Core 的 feature 组合纳入 CI。
- 阶段三的 3.5 与阶段二的 2.2 都会改 `peer_manager/mod.rs`，不要同时进行。
- 阶段五最后做。

## 8. 风险

| 风险 | 应对 |
| --- | --- |
| 1.11 改变 `ZCPacket` 大小并在中继路径增加虚调用 | 用基准和 `size_of` 验收，有退化就保留原状并在白名单中说明 |
| 1.1、1.3 改动外部 crate 可见的导入路径 | 同一个 PR 内更新 `easytier`、`easytier-web`、`easytier-gui`、`easytier-contrib` |
| 2.1 涉及 18 个文件，容易与进行中的功能开发冲突 | 先合入分类表，再按使用方分批提交，每批保持可编译 |
| 3.5 改变过滤器与内置处理的相对顺序 | 动手前把现有优先级顺序写成测试 |
| 4.2 的停用实现让最小构建变大 | 停用类型必须为零大小且无额外依赖，4.5 做体积对比 |
| 4.4 首次逐 feature 检查暴露存量问题 | 作为独立任务先修复，再接入 CI |
| 阶段五的公开接口过宽 | 5.2 逐项评审，优先合并成语义完整的操作 |
| 阶段五改变 WASM 产物 | 5.8 保留原产物文件名，对比导出符号 |
| 与上游合并冲突（仓库持续合并 upstream 的 PR） | 纯移动的 PR 尽量小且快速合入；大文件拆分（2.3、2.5）安排在上游改动较少的窗口 |

## 9. 明确不做

- 不把 `peers`、`connectivity`、`gateway` 拆成 crate。
- 不回并 `easytier-utils`、`easytier-discovery`、`easytier-smoltcp`。
- 不合并或重命名现有 feature。
- 不为只有一个实现、又不承担模块隔离作用的类型新增 trait。
- 不移动 `rpc/standalone.rs`。

## 10. 本计划的依据和局限

- 依赖图来自对 `use crate::…` 路径的静态分析，不含测试代码。宏展开产生的引用和全限定路径的少数写法可能漏计，任务 0.1 的脚本落地后以脚本结果为准。
- 3.2 的问题三（管线开销）是读代码得出的判断，没有做性能剖析，所以阶段三以 3.1 的验证为前提。
- 没有测量过编译时间，「拆 crate 能否改善编译」目前没有数据，这是不拆中间层的原因之一。
- 5.2 列出的方法清单按名称匹配得出，可能有误报和遗漏，5.1 的试编译会给出准确清单。
- 制定计划期间没有运行构建和测试。

### 2.1 方法归属复核（基线 f176322f）

生产实现为 `CorePeerContext`。`RuntimeConfigContext` 位于测试模块内。47 个方法按实际读取或写入的状态分组如下。

| 职责 | 方法 | 生命周期 |
| --- | --- | --- |
| 身份与策略 | `network_identity`, `network_name`, `instance_id`, `hostname`, `easytier_version`, `host_routing_policy`, `flags`, `packet_policy`, `disable_relay_data`, `secure_mode`, `ospf_update_my_foreign_network_interval_sec`, `max_direct_conns_per_peer_in_foreign_network`, `hmac_secret_digest` | 每个已发布的 `Arc<PeerRuntimeSnapshot>` 不可变。配置仓库可整体替换版本。 |
| 身份与策略中的路由及观察值 | `ipv4`, `ipv6`, `proxy_cidrs`, `proxy_networks`, `is_ip_in_same_network`, `is_ip_local_ipv6`, `is_ip_local_virtual_ip`, `stun_info`, `advertised_ipv6_public_addr_prefix`, `feature_flags`, `set_avoid_relay_data_preference`, `subscribe_runtime_changes` | 地址及网段随配置发布。STUN 和 IPv6 租约有独立的宿主数据源，中继偏好有独立更新。 |
| 凭证与信任 | `peer_groups`, `acl_group_declarations`, `pinned_remote_static_pubkey`, `secret_proof`, `secret_digest`, `is_pubkey_trusted`, `is_pubkey_trusted_with_source`, `list_trusted_keys`, `trusted_credential_pubkeys`, `remove_expired_credentials`, `update_trusted_keys`, `remove_trusted_keys` | 组、密钥证明和端点绑定使用已发布配置。OSPF 信任表和本地凭证可分别更新。 |
| 限速与指标 | `send_queue_slots`, `send_queue_full_counter`, `record_control_tx`, `record_control_rx`, `udp_fec_metrics`, `recv_limiter`, `foreign_forward_limiter` | 收发计数及队列按网络持有，限速值跟随当前配置。外部网络共享父实例的指标注册表。 |
| 事件 | `issue_event`, `subscribe_peer_events`, `issue_credential_changed` | 节点变动先通知本实例的订阅者，再交给宿主的 `CoreEventSink`。凭证变动直接通知宿主。 |


### 5.1 拆分试编译和接口复核

在隔离工作树中直接移动两个目录。完整管理面第一次试编译产生 33 条诊断，包含重复调用。精简 WASI 独立试编译暴露 4 条诊断。完整 WASI 和浏览器宿主隧道随后分别暴露数据面错误构造和宿主异步操作提交的可见性问题。

| 边界 | 实际处理 |
| --- | --- |
| 配置事务 | 由 `CoreInstance::apply_config_patch` 串行执行和持久化，保留子补丁部分提交、端口预留、入口客户端回滚、凭证发布和事件顺序。管理 crate 实现持久化接口。 |
| 状态及服务 | 实例查找、实例列表、状态版本及等待、监听绑定租约、受保护的 TCP 端口、WASI 时钟域及编码 RPC 会话按具体用途公开。受信密钥及外部网络使用现有公开类型。 |
| feature | 管理服务和客户端由管理 crate 选择，`bound-instance` 控制绑定实例的适配接口。宿主消息隧道移至 WASI crate。浏览器配置生成器原来也直接消费 Core 的 cdylib，现由同一个 guest crate 为 wasm32-unknown-unknown 导出三个 wasm-bindgen 入口。 |
| 反向依赖 | 生产 Core 对两个新 crate 的引用均为零。六个跨模块 RPC 测试随管理面移动，实例配置事务测试保留在 Core；WASI 配置夹具和监听队列测试随 guest 移动。 |
