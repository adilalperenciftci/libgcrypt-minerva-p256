#!/usr/bin/env python3
import csv
import hashlib
import heapq
import json
import re
import secrets
import statistics
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from ecdsa import NIST256p, SigningKey, util


def nonce_audit(root: Path, version: str, secret: int) -> dict:
    fastest = []
    block_fastest = []
    baseline = []
    block = []

    def flush_block() -> None:
        median = statistics.median(sample[0] for _, sample in block)
        for index, sample in block:
            entry = (median - sample[0], -index, sample)
            if len(block_fastest) < 56:
                heapq.heappush(block_fastest, entry)
            elif entry > block_fastest[0]:
                heapq.heapreplace(block_fastest, entry)
        block.clear()

    with (root / f"work/sigs/{version}.csv").open(newline="") as source:
        for index, row in enumerate(csv.DictReader(source), 1):
            if row["core_start"] != row["core_end"]:
                continue
            sample = (
                int(row["cycles"]),
                int(row["hash"], 16),
                int(row["r"], 16),
                int(row["s"], 16),
            )
            if len(baseline) < 5000:
                baseline.append(sample)
            block.append((index, sample))
            if len(block) == 5000:
                flush_block()
            entry = (-sample[0], -index, sample)
            if len(fastest) < 56:
                heapq.heappush(fastest, entry)
            elif entry > fastest[0]:
                heapq.heapreplace(fastest, entry)
    if block:
        flush_block()

    bound = NIST256p.order >> 6

    def short_count(samples: list[tuple[int, int, int, int]]) -> int:
        return sum(
            ((z + r * secret) * pow(s, -1, NIST256p.order)) % NIST256p.order < bound
            for _, z, r, s in samples
        )

    return {
        "version": version,
        "nonce_bound_bits": 6,
        "fastest_raw_count": len(fastest),
        "fastest_raw_short_count": short_count([sample for _, _, sample in fastest]),
        "fastest_block_count": len(block_fastest),
        "fastest_block_short_count": short_count([sample for _, _, sample in block_fastest]),
        "baseline_count": len(baseline),
        "baseline_short_count": short_count(baseline),
    }


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    recovered_file = root / "sealed/recovered-1.8.4.txt"
    if not recovered_file.is_file():
        raise SystemExit("No recovered key to verify")

    recovered_hex = recovered_file.read_text().strip()
    recovered = int(recovered_hex, 16)
    sealed = int((root / "sealed/priv.txt").read_text().strip(), 16)
    private_match = recovered == sealed
    point = recovered * NIST256p.generator
    public_hex = (root / "work/public-1.8.4.txt").read_text().strip()
    public_match = ("04" + f"{point.x():064x}" + f"{point.y():064x}") == public_hex
    if not private_match or not public_match:
        result = {"private_match": private_match, "public_match": public_match}
        (root / "work/logs/verify.json").write_text(json.dumps(result, indent=2) + "\n")
        raise SystemExit("Recovered key mismatch")

    key = SigningKey.from_secret_exponent(recovered, curve=NIST256p)
    signatures = root / "work/logs/fresh-signatures.csv"
    with signatures.open("w", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(("hash", "r", "s"))
        for _ in range(1000):
            digest = hashlib.sha256(secrets.token_bytes(48)).digest()
            signature = key.sign_digest(digest, sigencode=util.sigencode_string)
            writer.writerow((digest.hex(), signature[:32].hex(), signature[32:].hex()))

    check = subprocess.run(
        [str(root / "build/libcheck-1.8.4"),
         str(root / "work/public-1.8.4.txt"),
         str(signatures)],
        capture_output=True, text=True, check=True,
    )
    match = re.fullmatch(r"version=([^\s]+) checked=(\d+) pass=(\d+)", check.stdout.strip())
    if not match:
        raise SystemExit(f"Unexpected library result: {check.stdout}")
    version, checked, passed = match.groups()
    result = {
        "utc": datetime.now(timezone.utc).isoformat(),
        "private_match": private_match,
        "public_match": public_match,
        "library_version": version,
        "fresh_messages": 1000,
        "library_checked": int(checked),
        "library_pass": int(passed),
        "key_first_bytes": recovered_hex[:4],
        "key_last_bytes": recovered_hex[-4:],
        "nonce_audit": [nonce_audit(root, "1.8.4", recovered)],
    }
    fixed_private = root / "sealed/priv-1.8.5.txt"
    fixed_csv = root / "work/sigs/1.8.5.csv"
    if fixed_private.is_file() and fixed_csv.is_file():
        fixed_secret = int(fixed_private.read_text().strip(), 16)
        fixed_point = fixed_secret * NIST256p.generator
        fixed_public = (root / "work/public-1.8.5.txt").read_text().strip()
        result["fixed_public_match"] = (
            "04" + f"{fixed_point.x():064x}" + f"{fixed_point.y():064x}"
        ) == fixed_public
        if not result["fixed_public_match"]:
            (root / "work/logs/verify.json").write_text(json.dumps(result, indent=2) + "\n")
            raise SystemExit("Fixed-version private/public mismatch")
        result["nonce_audit"].append(
            nonce_audit(root, "1.8.5", fixed_secret)
        )
    (root / "work/logs/verify.json").write_text(json.dumps(result, indent=2) + "\n")
    if result["library_checked"] != 1000 or result["library_pass"] != 1000:
        raise SystemExit("Fresh signature verification count mismatch")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
