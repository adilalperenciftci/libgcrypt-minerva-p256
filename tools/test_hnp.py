#!/usr/bin/env python3
import random

from ecdsa import NIST256p
from fpylll import BKZ, LLL

from hnp import ORDER, check_rows, lattice


def main() -> None:
    rng = random.Random(20261220)
    secret = rng.randrange(1, ORDER)
    point = secret * NIST256p.generator
    public = (point.x(), point.y())
    bits = 16
    samples = []
    for _ in range(24):
        nonce = rng.randrange(1, ORDER >> bits)
        z = rng.randrange(ORDER)
        r = (nonce * NIST256p.generator).x() % ORDER
        s = pow(nonce, -1, ORDER) * (z + r * secret) % ORDER
        assert (z + r * secret) * pow(s, -1, ORDER) % ORDER == nonce
        samples.append((z, r, s, 0))
    basis = lattice(samples, bits)
    LLL.reduction(basis, delta=0.99)
    recovered, _ = check_rows(basis, public, set())
    assert recovered == secret
    BKZ.reduction(basis, BKZ.Param(block_size=15, max_loops=1))
    assert check_rows(basis, public, set())[0] == secret
    wrong = ((secret + 1) * NIST256p.generator)
    assert check_rows(basis, (wrong.x(), wrong.y()), set())[0] is None
    print("hnp self-test ok: recovers a synthetic key, rejects a wrong public key")


if __name__ == "__main__":
    main()
