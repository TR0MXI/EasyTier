# Benchmarks

Criterion benchmarks for EasyTier hot paths.

| Bench                     | What it measures                                                                |
| ------------------------- | ------------------------------------------------------------------------------- |
| `packet_bytes_extraction` | `ZCPacket::payload_bytes` / `tunnel_payload_bytes` extraction (advance hot path) |

## Packet Bytes Extraction

Criterion benchmark for `ZCPacket` bytes extraction — the methods touched by the
`advance`-based slicing refactor. Measures `payload_bytes` and
`tunnel_payload_bytes` at two payload sizes (1280, 4096). Setup
(`ZCPacket::new_with_payload`) runs in the benchmark harness's preparation
phase and is excluded from the timed region, so the numbers reflect only the
extraction call.

### Quick start

```bash
cargo bench --bench packet_bytes_extraction
```

Smoke run:

```bash
PACKET_BYTES_MEASUREMENT_SECS=2 \
PACKET_BYTES_WARMUP_SECS=1 \
PACKET_BYTES_SAMPLE_SIZE=10 \
cargo bench --bench packet_bytes_extraction -- --quiet
```

### Environment variables

| Variable                        | Default | Notes                        |
| ------------------------------- | ------- | ---------------------------- |
| `PACKET_BYTES_MEASUREMENT_SECS` | `10`    | Criterion `measurement_time` |
| `PACKET_BYTES_WARMUP_SECS`      | `3`     | Criterion `warm_up_time`     |
| `PACKET_BYTES_SAMPLE_SIZE`      | `10`    | Criterion `sample_size` (min 10) |

## Core implementation crate comparison

From the workspace root, build a test executable for each revision with the
same Rust toolchain, features, optimization settings and benchmark fixtures.
For a revision that predates the workloads, apply only their test instrumentation
to a copy of that revision. Keep each executable before building the next one.

```bash
CARGO_PROFILE_RELEASE_LTO=thin cargo test --locked -p easytier-core \
  --release --features proxy-smoltcp-stack --lib --no-run --message-format=json |
  jq -r 'select(.reason == "compiler-artifact" and .target.name == "easytier_core" and .executable != null) | .executable' |
  xargs -I '{}' cp '{}' /tmp/easytier-core-before
# Repeat in the candidate tree and copy to /tmp/easytier-core-after.
python3 script/benchmark-core-libs.py /tmp/easytier-core-before /tmp/easytier-core-after
```

Each process runs a warm-up and nine timed samples per workload on a single
test thread. The driver alternates the order of the two executables over six
pairs. It reports the median time per operation for each executable and the
median of the within-pair ratios. The default gate allows at most 5% higher
latency on each workload. Run on an idle machine.

| Workload | Timed operation |
| --- | --- |
| `txt_resolver` | Resolve one TXT URL using an in-memory host resolver with two valid candidates. |
| `proxy_ring` | Deliver an ICMP packet from one running Core instance through a ring tunnel to the other instance's proxy host. |
| `udp_nat_64`, `udp_nat_1200` | Construct and classify an outbound NAT datagram and return its 64- or 1200-byte payload. |
| `smoltcp_echo` | Inject a 1200-byte IPv4 datagram, receive and echo it on a smoltcp UDP socket, then check the complete reply payload. |
| `inbound_0`, `inbound_2`, `inbound_6` | Load a pipeline snapshot and pass a 64-byte packet through zero, two or six async peer filters. |
| `nic_outbound` | Route a 64-byte IPv4 datagram through the local exit-node fallback and verify delivery at the peer ingress queue. |
| `relay_encrypt_64`, `relay_encrypt_1200` | Attach a negotiated AES-GCM session and encrypt a 64- or 1200-byte packet at the connection writer. The test also prints `size_of::<ZCPacket>()`. |

These workloads measure local latency. Separate pointer-identity tests cover
unfragmented UDP forwarding and smoltcp ingress buffer ownership.

### Reference run

Measured on an Apple M5 (macOS arm64, Rust 1.95.0) with thin LTO and one
codegen unit. The baseline was a snapshot of the working tree immediately
before extracting the libraries, including its existing uncommitted changes.
Both executables used the same workloads and assertions. Each percentage
comes from paired runs, so it can differ from the ratio of the two columns.

| Workload | Before (ns/op) | After (ns/op) | Paired change |
| --- | ---: | ---: | ---: |
| `txt_resolver` | 469.0 | 414.5 | −11.08% |
| `proxy_ring` | 12,343.5 | 12,341.0 | +0.46% |
| `udp_nat_64` | 69.0 | 64.5 | −4.33% |
| `udp_nat_1200` | 94.0 | 76.0 | −19.68% |
| `smoltcp_echo` | 24,157.5 | 24,093.5 | −0.14% |

### Core reorganization baseline

Reference commit `f176322f`, Apple M5, macOS arm64, Rust 1.95.0. The
release test binaries use thin LTO, one codegen unit and
`proxy-smoltcp-stack`. Both include the same benchmark fixtures. The only
production change in the candidate below is task 1.11.

| Workload | Baseline (ns/op) | Task 1.11 (ns/op) | Median paired change |
| --- | ---: | ---: | ---: |
| txt_resolver | 561 | 568.5 | +2.32% |
| proxy_ring | 13912 | 13667 | −1.97% |
| udp_nat_64 | 84 | 80 | −8.50% |
| udp_nat_1200 | 104.5 | 99 | −4.44% |
| smoltcp_echo | 26219 | 25814 | −1.32% |
| inbound_0 | 43 | 44.5 | +3.46% |
| inbound_2 | 108 | 109 | −1.43% |
| inbound_6 | 219.5 | 223.5 | +2.20% |
| nic_outbound | 12767 | 12989 | −0.54% |
| relay_encrypt_64 | 108 | 108 | +2.29% |
| relay_encrypt_1200 | 304.5 | 311.5 | +1.27% |

The relay encryptor increases `size_of::<ZCPacket>()` from 120 to 128 bytes.
A second run restricted to the connection writer's AES-GCM relay path used
24 alternating pairs. The median paired changes were +1.05% for 64-byte
packets (bootstrap 95% interval 0.00% to +4.21%) and +0.19% for 1200 bytes
(−1.13% to +1.18%). We adopted the change on the basis of this measurement
and the existing 5% latency gate. The connection writer still assigns sequence
numbers, including when it encrypts batches.

| Baseline operation | Result |
| --- | ---: |
| Clean native `cargo build -p easytier-core --timings`, dev debug info disabled | 44.18 s |
| Same build after touching Core's lib.rs | 6.25 s |
| Native `--release --no-default-features` rlib | 43,920,152 bytes |
| Native `--release --no-default-features` dylib | 16,720 bytes |
| WASI build, raw | 7,822,458 bytes |
| WASI build, optimized go_host guest (Binaryen 131) | 6,953,980 bytes |

The five-package CI nextest selection with `--features full --profile ci
--no-fail-fast` ran 1613 tests on this unprivileged Mac. 1609 passed, four
failed opening the TUN device with permission denied, and seven were skipped.
The four failures were `test_magic_dns_runner`, `test_magic_dns_server_instance`,
`saturated_forwarding_keeps_tun_dns_available_and_shutdown_cancels_replies`,
and `tun_test`.


The full stage-one tree (all dependency moves plus task 1.11) was compared
with the same instrumented baseline. An initial six-pair run overlapped a
Rust build and exceeded the gate on TXT resolution (+12.39%) and 64-byte UDP
NAT (+6.26%). Twelve alternating pairs without a concurrent project build
gave the following results.

| Workload | Baseline (ns/op) | Stage one (ns/op) | Median paired change |
| --- | ---: | ---: | ---: |
| txt_resolver | 413.0 | 410.0 | -0.36% |
| proxy_ring | 12664.5 | 12203.0 | +0.16% |
| udp_nat_64 | 65.0 | 64.0 | -3.01% |
| udp_nat_1200 | 76.0 | 75.5 | +0.00% |
| smoltcp_echo | 23946.5 | 23666.0 | -0.72% |
| inbound_0 | 33.0 | 33.0 | +1.52% |
| inbound_2 | 82.5 | 82.5 | +0.01% |
| inbound_6 | 172.0 | 168.0 | -1.76% |
| nic_outbound | 11998.0 | 11950.5 | -0.14% |
| relay_encrypt_64 | 85.0 | 84.5 | +0.00% |
| relay_encrypt_1200 | 236.5 | 238.0 | +0.42% |


The recorded stage-two incremental Core build took 15.68 s. The stage-zero run after touching lib.rs took 6.25 s.

### Inbound profile

Seven runs of the two-instance ring workload sent 300,000 ICMP packets each.
On macOS, `sample PID 2 1` began after the first timed batch, using a release
build with symbols, thin LTO and a one-millisecond sampling interval. Of 9,882
samples on the single runtime thread, 7,315 were parked. Local delivery
appeared in 272 stacks, including 209 in the filter loop and its callees.
Subtracting direct children in the call trees gives 52 samples in the loop
itself (19.1% of local delivery and 2.0% of unparked runtime samples). The
other 157 include the filters' own work. Background compilation was active
during sampling. The profile justifies testing the worker cache, header
predicates and direct dispatch independently.

### Peer refactoring and inbound filter candidates

Each of 12 rounds exercised five separate release executables on the same
fixtures. Odd rounds used implementation order and even rounds reversed it.
The percentages below are medians of the within-round latency changes.
The task's active Cargo commands were paused during the series. A compilation
already dispatched to the shared compiler cache continued during the first
rounds.

| Workload | Stage 2 vs 1 | Remove OSPF filter (3.2) | Worker cache (3.3) | Header predicate (3.4) |
| --- | ---: | ---: | ---: | ---: |
| `txt_resolver` | -0.30% | -2.99% | -0.58% | +5.25% |
| `proxy_ring` | +2.04% | -3.59% | -0.85% | +0.61% |
| `udp_nat_64` | +1.60% | -2.71% | -1.44% | +3.61% |
| `udp_nat_1200` | +0.00% | -4.63% | +0.30% | -0.20% |
| `smoltcp_echo` | +3.47% | -1.11% | +0.76% | +0.11% |
| `inbound_0` | +5.09% | -4.48% | -7.11% | +4.59% |
| `inbound_2` | +4.75% | -3.95% | -3.00% | +5.81% |
| `inbound_6` | +0.77% | -2.33% | -4.27% | +15.53% |
| `nic_outbound` | +0.02% | -0.31% | -0.98% | +0.89% |
| `relay_encrypt_64` | -0.01% | -1.18% | -3.23% | +9.95% |
| `relay_encrypt_1200` | +0.35% | -4.15% | +0.21% | +7.57% |

Removing the empty OSPF filter reduced ring delivery time by 3.59% in this
series. The worker cache reduced the zero, two and six-filter pipeline times
by 7.11%, 3.00% and 4.27%. Workers release their cached entry list when their
queue drains, so idle workers can release unregistered services.

The default synchronous predicate increased time by 15.53% with six matching
filters. Ring delivery time increased by 0.61%. The predicate candidate was
dropped. The direct-dispatch comparison uses the worker cache as its parent.

### Built-in dispatch experiment (3.5)

The comparison used the worker cache from 3.3 as its control. Each of six
pairs ran the same release workloads in alternating order at background priority.
No project build ran during these measurements. The priority test covered
filters registered before and after the built-in NIC and RPC handlers,
including removal of the later filter.

| Workload | Worker cache (ns/op) | Direct dispatch (ns/op) | Median paired change |
| --- | ---: | ---: | ---: |
| `txt_resolver` | 2548.0 | 2581.0 | +0.76% |
| `proxy_ring` | 27252.5 | 27477.0 | +1.19% |
| `udp_nat_64` | 431.5 | 432.0 | -3.86% |
| `udp_nat_1200` | 512.5 | 511.5 | +1.08% |
| `smoltcp_echo` | 45089.0 | 44957.5 | -0.79% |
| `inbound_0` | 194.0 | 196.0 | +5.15% |
| `inbound_2` | 501.0 | 584.5 | +19.09% |
| `inbound_6` | 1076.5 | 1360.0 | +30.88% |
| `nic_outbound` | 22617.0 | 23226.0 | +2.57% |
| `relay_encrypt_64` | 634.0 | 634.5 | +0.16% |
| `relay_encrypt_1200` | 1293.5 | 1558.0 | +20.76% |

Ring delivery and the inbound filter workloads showed no gain. The candidate
was dropped, and the registration-order test was retained.

### Integrated Core versus the original baseline

The instrumented baseline at `f176322f` and the split Core with the worker
cache ran 12 alternating pairs on the same Mac at background priority, with
one test thread and no concurrent project build. Each binary ran the same 11
workloads. The registration-order regression test was added after the release
build started, so it is verified separately. Production sources were identical
to the integrated working tree at measurement time.

| Workload | Baseline (ns/op) | Integrated Core (ns/op) | Median paired change |
| --- | ---: | ---: | ---: |
| `txt_resolver` | 2524.5 | 2463.5 | -2.87% |
| `proxy_ring` | 26899.0 | 27451.0 | +1.60% |
| `udp_nat_64` | 413.5 | 419.5 | -2.10% |
| `udp_nat_1200` | 503.0 | 512.0 | +1.27% |
| `smoltcp_echo` | 44969.0 | 44582.5 | -0.02% |
| `inbound_0` | 225.0 | 194.5 | -13.16% |
| `inbound_2` | 501.0 | 447.0 | -0.71% |
| `inbound_6` | 1065.0 | 1063.5 | +0.05% |
| `nic_outbound` | 22742.5 | 22902.0 | +0.59% |
| `relay_encrypt_64` | 628.0 | 638.0 | +1.34% |
| `relay_encrypt_1200` | 1544.0 | 1571.0 | +1.15% |

All workloads met the 5% gate. The zero-filter inbound path had the largest
reduction. Each percentage describes that workload at background priority.

### Native library and Go guest sizes

The native column uses `cargo build -p easytier-core --release --no-default-features`.
The guest columns use the Go-host feature set in `script/build-wasi-core.sh`
and Binaryen 131. Sizes are bytes. The split-crate guest in this table was
built before the worker cache was integrated.

| Snapshot | Minimal native rlib | Raw WASI guest | Optimized Go guest |
| --- | ---: | ---: | ---: |
| Baseline `f176322f` | 43,920,152 | 7,822,458 | 6,953,980 |
| Stage two | 44,042,752 | 7,826,497 | 6,957,848 |
| Stage four, first gateway assembly | 44,163,880 | 7,826,106 | 6,957,416 |
| Split management and WASI crates | 39,190,664 | 9,456,846 | 8,345,109 |

All four raw guests and all four optimized guests have the same 43 imports,
53 exports and function signatures. The exported memory starts at 28 pages
in the first three snapshots and at 26 in the split guest, with no declared
maximum in any snapshot. The split reduced the native rlib by 4,729,488 bytes
and increased the optimized guest by 1,391,129 bytes relative to baseline.

In the raw baseline guest, 12,161 functions occupy a 7,032,296-byte code
section. The split guest has 11,009 functions and an 8,800,897-byte code
section. The data section shrank from 761,956 to 630,046 bytes. Cargo's
normal-dependency feature sets for the WASI target match across all third-party
packages in the baseline and current workspace.

The Go host suite ran against a temporary copy embedding that split guest.
Its only failure on this Mac was `TestPublicConfigUsesCoreUDPPortForwardForMaximumPayload`.
The original baseline guest reproduced the same `write: message too long`
at the host socket. The test sends 65,507 bytes and the host's
`net.inet.udp.maxdgram` was 9,216.

On Linux, the Go workflow regenerated the guest and Go bindings from the
checkout and passed the Go suite with that guest, including the maximum
datagram test. The JavaScript host workflow built the browser and Cloudflare
guests and passed the runtime and host suites. Both runs used commit
`b771655360ae43b1565fd23718d0b16dcfea71c0` of the review stack.
[Go host run](https://github.com/TR0MXI/EasyTier/actions/runs/47516273377)
and [JavaScript host run](https://github.com/TR0MXI/EasyTier/actions/runs/47516275579).

The Linux nextest archive ran 2,182 tests successfully and skipped 12.
The same workflow passed workspace Clippy, the native and Core feature
sweeps, the standalone management tests, the WASI checks and the
wasm-pack configuration generator build. [Linux validation](https://github.com/TR0MXI/EasyTier/actions/runs/47515733178).
