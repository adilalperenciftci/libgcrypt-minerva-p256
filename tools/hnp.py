#!/usr/bin/env python3
import argparse
import csv
import heapq
import json
import statistics
import time
from datetime import datetime, timezone
from pathlib import Path

from ecdsa import NIST256p
from fpylll import BKZ, IntegerMatrix, LLL


ORDER = NIST256p.order
GRID_D = (56, 64, 72, 80, 88, 96, 104, 112, 128, 144, 160, 176)
GRID_L = (6, 5, 4, 3, 2)
GRID_B = (15, 20, 25, 30)


def read_fastest(
    path: Path, limit: int, selection: str
) -> tuple[list[tuple[int, int, int, int]], int]:
    heap = []
    count = 0
    block = []

    def flush() -> None:
        baseline = statistics.median(item[1] for item in block) if selection == "block" else 0
        for index, cycles, sample in block:
            entry = (baseline - cycles, -index, cycles, sample)
            if len(heap) < limit:
                heapq.heappush(heap, entry)
            elif entry > heap[0]:
                heapq.heapreplace(heap, entry)
        block.clear()

    with path.open(newline="") as source:
        for row in csv.DictReader(source):
            count += 1
            if row["core_start"] != row["core_end"]:
                continue
            cycles = int(row["cycles"])
            sample = (int(row["hash"], 16), int(row["r"], 16), int(row["s"], 16))
            block.append((count, cycles, sample))
            if len(block) == 5000:
                flush()
    if block:
        flush()
    fastest = [(-score, -index, cycles, *sample)
               for score, index, cycles, sample in heap]
    fastest.sort()
    return [(z, r, s, cycles) for _, _, cycles, z, r, s in fastest], count


def lattice(samples: list[tuple[int, int, int, int]], bits: int) -> IntegerMatrix:
    d = len(samples)
    weight = 1 << (bits + 1)
    center = (ORDER >> bits) // 2
    basis = IntegerMatrix(d + 2, d + 2, int_type="mpz")
    for i, (z, r, s, _) in enumerate(samples):
        inverse = pow(s, -1, ORDER)
        t = r * inverse % ORDER
        a = z * inverse % ORDER
        basis[i, i] = ORDER * weight
        basis[d, i] = t * weight
        basis[d + 1, i] = (a - center) * weight
    basis[d, d] = 1
    basis[d + 1, d + 1] = ORDER
    return basis


def public_coordinates(path: Path) -> tuple[int, int]:
    point = bytes.fromhex(path.read_text().strip())
    if len(point) != 65 or point[0] != 4:
        raise ValueError("Expected an uncompressed P-256 public point")
    return int.from_bytes(point[1:33], "big"), int.from_bytes(point[33:], "big")


def check_rows(
    basis: IntegerMatrix, public: tuple[int, int], tested: set[int]
) -> tuple[int | None, int]:
    coordinate = basis.ncols - 2
    embedded = basis.ncols - 1
    candidates = 0
    for i in range(basis.nrows):
        marker = int(basis[i, embedded])
        if abs(marker) != ORDER:
            continue
        candidate = (int(basis[i, coordinate]) * (1 if marker > 0 else -1)) % ORDER
        if not candidate or candidate in tested:
            continue
        tested.add(candidate)
        candidates += 1
        point = candidate * NIST256p.generator
        if (point.x(), point.y()) == public:
            return candidate, candidates
    return None, candidates


def schedule(previous: Path | None) -> list[tuple[int, int, int]]:
    if previous:
        return [
            (item["d"], item["l"], item["bkz"])
            for line in previous.read_text().splitlines()
            if (item := json.loads(line)).get("status") == "attempt"
        ]
    return [
        (d, bits, block)
        for d in GRID_D
        for bits in GRID_L
        if d * bits >= 320
        for block in GRID_B
    ]


def run(args: argparse.Namespace) -> None:
    attempts = schedule(args.replay)
    if not attempts:
        raise SystemExit("Empty attempt schedule")
    max_d = max(d for d, _, _ in attempts)
    start = time.perf_counter()
    fastest, count = read_fastest(args.csv, max_d, args.selection)
    selection_s = time.perf_counter() - start
    if len(fastest) < max_d:
        raise SystemExit("Too few same-core signatures")
    public = public_coordinates(args.public)
    tested: set[int] = set()
    current = None
    basis = None
    completed = 0
    with args.log.open("w") as log:
        for d, bits, block in attempts:
            if time.perf_counter() - start >= args.max_seconds:
                log.write(json.dumps({"status": "budget_exhausted",
                                      "elapsed_s": time.perf_counter() - start}) + "\n")
                break
            stage_start = time.perf_counter()
            if current != (d, bits):
                basis = lattice(fastest[:d], bits)
                LLL.reduction(basis, delta=0.99)
                current = (d, bits)
            BKZ.reduction(basis, BKZ.Param(block_size=block, max_loops=1))
            candidate, checked = check_rows(basis, public, tested)
            elapsed = time.perf_counter() - start
            record = {
                "status": "attempt",
                "utc": datetime.now(timezone.utc).isoformat(),
                "version": args.version,
                "selection": args.selection,
                "signatures_collected": count,
                "d": d,
                "l": bits,
                "bkz": block,
                "selection_s": round(selection_s, 3),
                "stage_s": round(time.perf_counter() - stage_start, 3),
                "elapsed_s": round(elapsed, 3),
                "candidates_checked": checked,
                "success": candidate is not None,
            }
            log.write(json.dumps(record) + "\n")
            log.flush()
            print(json.dumps(record), flush=True)
            completed += 1
            if candidate is not None:
                args.recovered.write_text(f"{candidate:064x}\n")
                args.win.write_text(json.dumps(record, indent=2) + "\n")
                return
        result = {
            "status": "no_recovery",
            "version": args.version,
            "selection": args.selection,
            "signatures_collected": count,
            "attempts_completed": completed,
            "elapsed_s": round(time.perf_counter() - start, 3),
        }
        log.write(json.dumps(result) + "\n")
        print(json.dumps(result), flush=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", type=Path, required=True)
    parser.add_argument("--public", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--log", type=Path, required=True)
    parser.add_argument("--recovered", type=Path, required=True)
    parser.add_argument("--win", type=Path, required=True)
    parser.add_argument("--replay", type=Path)
    parser.add_argument("--selection", choices=("raw", "block"), default="raw")
    parser.add_argument("--max-seconds", type=float, default=6000)
    run(parser.parse_args())


if __name__ == "__main__":
    main()
