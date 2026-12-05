#!/usr/bin/env python3
"""Compare two optimized easytier-core lib test binaries on identical local workloads."""

import argparse
import math
from pathlib import Path
import re
import statistics
import subprocess

METRICS = (
    "txt_resolver", "proxy_ring", "udp_nat_64", "udp_nat_1200", "smoltcp_echo",
    "inbound_0", "inbound_2", "inbound_6", "nic_outbound",
    "relay_encrypt_64", "relay_encrypt_1200",
)


def measure(binary):
    result = subprocess.run(
        [binary, "bench_", "--ignored", "--nocapture", "--test-threads=1"],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120,
    )
    if result.returncode:
        raise SystemExit(result.stdout)
    medians = {}
    for name in METRICS:
        samples = re.findall(rf"\b{name}_ns (\d+)$", result.stdout, re.MULTILINE)
        if len(samples) != 9:
            raise SystemExit(f"Expected nine {name} samples from {binary}\n{result.stdout}")
        medians[name] = statistics.median(map(int, samples))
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
    print("workload             before ns/op   after ns/op   paired change")
    for name in METRICS:
        before = [run[name] for run in runs["before"]]
        after = [run[name] for run in runs["after"]]
        change = 100 * (statistics.median(a / b for a, b in zip(after, before)) - 1)
        failed |= change > args.max_regression
        print(f"{name:20s} {statistics.median(before):12.1f} {statistics.median(after):13.1f} {change:+13.2f}%")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
