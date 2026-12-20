#!/usr/bin/env python3
import argparse
import csv
import json
from pathlib import Path

import numpy as np


def read_cycles(path: Path) -> tuple[np.ndarray, int]:
    cycles = []
    migrated = 0
    with path.open(newline="") as source:
        for row in csv.DictReader(source):
            if row["core_start"] != row["core_end"]:
                migrated += 1
                continue
            cycles.append(int(row["cycles"]))
    return np.asarray(cycles, dtype=np.int64), migrated


def statistics(cycles: np.ndarray, migrated: int) -> dict:
    median = float(np.median(cycles))
    centered = cycles - median
    edges = np.arange(-500000, 500001, 50000)
    buckets = np.histogram(centered, bins=[-np.inf, *edges, np.inf])[0]
    block_medians = [float(np.median(cycles[i:i + 5000]))
                     for i in range(0, cycles.size, 5000)]
    block_centered = np.empty(cycles.size, dtype=np.float64)
    for block, block_median in enumerate(block_medians):
        start = block * 5000
        block_centered[start:start + 5000] = cycles[start:start + 5000] - block_median
    return {
        "count": int(cycles.size),
        "migrated": migrated,
        "mean": float(cycles.mean()),
        "stdev": float(cycles.std()),
        "median": median,
        "min": int(cycles.min()),
        "max": int(cycles.max()),
        "percentiles": {
            str(p): float(np.percentile(cycles, p))
            for p in (0.1, 1, 2, 5, 10, 20, 25, 50, 75, 90, 95, 99)
        },
        "relative_bucket_edges_cycles": [int(edge) for edge in edges],
        "relative_bucket_counts": [int(count) for count in buckets],
        "fast_tail_counts": {
            str(offset): int((centered < -offset).sum())
            for offset in (100000, 200000, 300000, 400000)
        },
        "block_size": 5000,
        "block_sizes": [min(5000, int(cycles.size - i))
                        for i in range(0, cycles.size, 5000)],
        "block_medians": block_medians,
        "block_median_span": max(block_medians) - min(block_medians),
        "block_relative_bucket_counts": [int(count) for count in
                                         np.histogram(block_centered,
                                                      bins=[-np.inf, *edges, np.inf])[0]],
        "block_fast_tail_counts": {
            str(offset): int((block_centered < -offset).sum())
            for offset in (100000, 200000, 300000, 400000)
        },
        "block_fast_tail_200000": [
            int((block_centered[i:i + 5000] < -200000).sum())
            for i in range(0, cycles.size, 5000)
        ],
    }


def plot_histogram(cycles: np.ndarray, out: Path) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.style.use("dark_background")
    fig, ax = plt.subplots(figsize=(12, 6.75), dpi=160)
    lo, hi = np.percentile(cycles, (0.1, 95))
    ax.hist(cycles, bins=np.linspace(lo, hi, 140), color="#55d6be", alpha=0.88)
    ax.set(xlabel="Signing cycles (rdtscp)", ylabel="Signatures",
           title="libgcrypt 1.8.4 ECDSA signing times (0.1st to 95th percentile)")
    ax.grid(alpha=0.15)
    fig.tight_layout()
    fig.savefig(out)
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("csv", type=Path)
    parser.add_argument("json", type=Path)
    parser.add_argument("--plot", type=Path)
    args = parser.parse_args()
    cycles, migrated = read_cycles(args.csv)
    if not cycles.size:
        raise SystemExit("No same-core signatures")
    result = statistics(cycles, migrated)
    args.json.write_text(json.dumps(result, indent=2) + "\n")
    if args.plot:
        plot_histogram(cycles, args.plot)
    print(json.dumps({
        key: result[key] for key in ("count", "migrated", "mean", "stdev", "min")
    }))


if __name__ == "__main__":
    main()
