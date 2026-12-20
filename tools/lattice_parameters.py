#!/usr/bin/env python3
import json
from pathlib import Path

from hnp import ORDER


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    win = json.loads((root / "work/logs/win-1.8.4.json").read_text())
    bits = win["l"]
    bound = ORDER >> bits
    result = {
        "curve": "NIST P-256",
        "order_hex": f"{ORDER:064x}",
        "order_bits": ORDER.bit_length(),
        "signatures_used": win["d"],
        "leading_zero_bits_assumed": bits,
        "nonce_upper_bound_hex": f"{bound:064x}",
        "recenter_hex": f"{bound // 2:064x}",
        "weight": 1 << (bits + 1),
        "embedding": "curve order",
        "dimension": win["d"] + 2,
        "lll_delta": 0.99,
        "bkz_block_size": win["bkz"],
        "selection": win["selection"],
    }
    (root / "work/logs/lattice-parameters.json").write_text(
        json.dumps(result, indent=2) + "\n"
    )
    print(json.dumps(result))


if __name__ == "__main__":
    main()
