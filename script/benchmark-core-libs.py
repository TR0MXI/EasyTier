#!/usr/bin/env python3
"""Compare two optimized easytier-core lib test binaries on identical local workloads."""

import argparse
import math
from pathlib import Path
import re
import statistics
import subprocess

METRICS = (
    "txt_resolver",
    "bench_proxy_ring_delivery:proxy_ring",
    "bench_proxy_ring_burst:proxy_ring",
    "bench_proxy_routed_batch:proxy_ring",
    "udp_nat_64", "udp_nat_1200", "udp_nat_reply_1200",
    "ip_reassemble_8_frags", "rpc_merge_16_pieces", "framed_read_1400",
    "token_bucket_try_consume", "stats_get_counter_hit",
    "secure_datagram_tx_rx_1200", "udp_fec_zero_loss_repair",
    "udp_fec_disabled_tx_rx", "flow_bindings_active_conn",
    "xor_encrypt_1200", "ospf_rebuild_64_peers", "ospf_lookup_next_hop",
    "acl_cache_hit", "acl_stateful_hit", "tcp_proxy_nat_rewrite",
    "smoltcp_echo", "inbound_0", "inbound_2", "inbound_6", "nic_outbound",
    "relay_encrypt_64", "relay_encrypt_1200",
)


def measure(binary):
    result = subprocess.run(
        [binary, "bench_", "--ignored", "--nocapture", "--test-threads=1"],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120,
    )
    if result.returncode:
        raise SystemExit(result.stdout)
    cur_test = None
    grouped = {}
    for line in result.stdout.splitlines():
        m = re.match(r"test (\S+) \.\.\. (.*)", line)
        if m:
            cur_test = m.group(1).split("::")[-1]
            rest = m.group(2)
            m2 = re.search(r"\b([a-z0-9_]+)_ns (\d+)$", rest)
            if m2:
                key = f"{cur_test}:{m2.group(1)}" if m2.group(1) == "proxy_ring" else m2.group(1)
                grouped.setdefault(key, []).append(int(m2.group(2)))
            continue
        m2 = re.match(r"([a-z0-9_]+)_ns (\d+)$", line.strip())
        if m2 and cur_test:
            key = f"{cur_test}:{m2.group(1)}" if m2.group(1) == "proxy_ring" else m2.group(1)
            grouped.setdefault(key, []).append(int(m2.group(2)))
    medians = {}
    for name in METRICS:
        samples = grouped.get(name, [])
        if len(samples) != 9:
            raise SystemExit(f"Expected nine {name} samples from {binary}\n{result.stdout}")
        medians[name] = statistics.median(samples)
    return medians


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--pairs", type=int, default=6)
    parser.add_argument("--max-regression", type=float, default=5.0, metavar="PERCENT")
    args = parser.parse_args()
    if args.pairs < 1 or not math.isfinite(args.max_regression) or args.max_regression < 0:
        parser.error("pairs must be positive and the regression threshold nonnegative")
    runs = {"before": [], "after": []}
    for pair in range(args.pairs):
        order = ("before", "after") if pair % 2 == 0 else ("after", "before")
        for label in order:
            runs[label].append(measure(getattr(args, label).resolve()))
    failed = False
    print("workload                              before ns/op   after ns/op   paired change")
    for name in METRICS:
        before = [run[name] for run in runs["before"]]
        after = [run[name] for run in runs["after"]]
        change = 100 * (statistics.median(a / b for a, b in zip(after, before)) - 1)
        failed |= change > args.max_regression
        print(f"{name:38s} {statistics.median(before):12.1f} {statistics.median(after):13.1f} {change:+13.2f}%")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
