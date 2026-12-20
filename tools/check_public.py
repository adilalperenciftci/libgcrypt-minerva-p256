#!/usr/bin/env python3
import argparse
import csv
from itertools import islice
from pathlib import Path

from ecdsa import NIST256p, VerifyingKey, util


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("public", type=Path)
    parser.add_argument("csv", type=Path)
    parser.add_argument("--limit", type=int, default=1000)
    args = parser.parse_args()

    public = bytes.fromhex(args.public.read_text().strip())
    if len(public) != 65 or public[0] != 4:
        raise SystemExit("Invalid public point")
    key = VerifyingKey.from_string(public[1:], curve=NIST256p)
    checked = 0
    with args.csv.open(newline="") as source:
        for row in islice(csv.DictReader(source), args.limit):
            r, s = int(row["r"], 16), int(row["s"], 16)
            signature = util.sigencode_string(r, s, NIST256p.order)
            key.verify_digest(signature, bytes.fromhex(row["hash"]),
                              sigdecode=util.sigdecode_string)
            checked += 1
    print(f"checked={checked} pass={checked}")


if __name__ == "__main__":
    main()
