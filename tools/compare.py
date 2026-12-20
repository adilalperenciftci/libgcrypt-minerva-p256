#!/usr/bin/env python3
import json
import math
from pathlib import Path

import numpy as np


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    old = json.loads((root / "work/logs/timing-1.8.4.json").read_text())
    fixed = json.loads((root / "work/logs/timing-1.8.5.json").read_text())
    threshold = 200000
    old_fast = old["block_fast_tail_counts"][str(threshold)]
    fixed_fast = fixed["block_fast_tail_counts"][str(threshold)]
    old_rate = old_fast / old["count"]
    fixed_rate = fixed_fast / fixed["count"]
    pooled = (old_fast + fixed_fast) / (old["count"] + fixed["count"])
    standard_error = math.sqrt(
        pooled * (1 - pooled) * (1 / old["count"] + 1 / fixed["count"])
    )
    z_score = (old_rate - fixed_rate) / standard_error if standard_error else 0
    rng = np.random.default_rng(20261220)
    old_blocks = (np.asarray(old["block_fast_tail_200000"], dtype=float) /
                  np.asarray(old["block_sizes"], dtype=float))
    fixed_blocks = (np.asarray(fixed["block_fast_tail_200000"], dtype=float) /
                    np.asarray(fixed["block_sizes"], dtype=float))
    old_draws = rng.integers(0, old_blocks.size, size=(2000, old_blocks.size))
    fixed_draws = rng.integers(0, fixed_blocks.size, size=(2000, fixed_blocks.size))
    differences = old_blocks[old_draws].mean(axis=1) - fixed_blocks[fixed_draws].mean(axis=1)
    result = {
        "threshold_cycles_below_each_median": threshold,
        "median_window_signatures": 5000,
        "vulnerable_count": old["count"],
        "vulnerable_fast_count": old_fast,
        "vulnerable_fast_rate": old_rate,
        "fixed_count": fixed["count"],
        "fixed_fast_count": fixed_fast,
        "fixed_fast_rate": fixed_rate,
        "fast_rate_ratio": old_rate / fixed_rate if fixed_rate else None,
        "two_proportion_z": z_score,
        "two_sided_normal_p": math.erfc(abs(z_score) / math.sqrt(2)),
        "rate_difference_ci_95": [float(x) for x in np.percentile(differences, (2.5, 97.5))],
        "bootstrap_blocks": int(old_blocks.size),
        "bootstrap_replicates": 2000,
        "bootstrap_seed": 20261220,
        "vulnerable_median_cycles": old["median"],
        "fixed_median_cycles": fixed["median"],
        "vulnerable_block_median_span": old["block_median_span"],
        "fixed_block_median_span": fixed["block_median_span"],
        "raw_tail_counts": {
            str(offset): {
                "vulnerable": old["fast_tail_counts"][str(offset)],
                "fixed": fixed["fast_tail_counts"][str(offset)],
            }
            for offset in (100000, 200000, 300000, 400000)
        },
        "raw_tail_note": "Exploratory comparison after the prespecified block-relative test",
        "relative_bucket_edges_cycles": old["relative_bucket_edges_cycles"],
        "vulnerable_bucket_counts": old["block_relative_bucket_counts"],
        "fixed_bucket_counts": fixed["block_relative_bucket_counts"],
    }
    (root / "work/logs/contrast.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({key: result[key] for key in (
        "vulnerable_fast_count", "fixed_fast_count", "fast_rate_ratio",
        "two_proportion_z", "two_sided_normal_p"
    )}))


if __name__ == "__main__":
    main()
