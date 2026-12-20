# Recovering a P-256 ECDSA key from libgcrypt 1.8.4 signing time

![1.8.4 vs 1.8.5 timing and the attack result](artifacts/minerva-1600x900.png)

libgcrypt 1.8.4 has a timing leak in ECDSA signing. `_gcry_mpi_ec_mul_point` runs its loop for as many bits as the nonce has, so a nonce with leading zero bits needs fewer iterations and the signature comes back a little sooner. That is the libgcrypt case from the Minerva paper [1], CVE-2019-13627 [2]. In 1.8.5 the nonce gets a multiple of the group order added before the multiplication, which leaves the signature unchanged, and the loop bound no longer follows the nonce. The two source changes I looked at are in [ec-mul-fix.diff](work/logs/ec-mul-fix.diff) and [ecc-ecdsa-fix.diff](work/logs/ecc-ecdsa-fix.diff).

I wanted to see whether that leak is enough to get the private key back on an ordinary machine, using nothing but signing times.

## Setup

Both versions are built from the official tarballs. I checked the detached signatures and wrote down the SHA-256 of each archive before building ([source-auth.log](work/logs/source-auth.log), [build-status.txt](work/logs/build-status.txt)). Everything ran in Kali on WSL2 on a Xeon E5-2690 v4 (2.60 GHz). WSL doesn't show the current core frequency or governor, so all timings stay in TSC cycles. The signer was pinned to core 2 with `taskset` and ran at `nice -10`, and it never moved to another core.

[signer.c](tools/signer.c) makes a fresh P-256 key, writes the private scalar to `sealed/priv.txt`, does 2,000 warm-up signatures and then signs 500,000 random 32-byte digests. Each `gcry_pk_sign` call sits between `cpuid`/`lfence`/`rdtscp` pairs, and every row of the CSV has the digest, `r`, `s`, the cycle count and the core ID. The 1.8.4 run took about 22 minutes. Mean 6,639,178 cycles, standard deviation 1,913,494, fastest 5,478,977. I checked 1,000 random signatures against the public key and they were all valid. Numbers are in [timing-1.8.4.json](work/logs/timing-1.8.4.json) and the histogram is [timing-hist.png](artifacts/timing-hist.png).

## Is the leak visible without the key?

Before touching the private key I compared the two captures using only public data. My planned test defined "fast" as more than 200,000 cycles under the median of each 5,000-signature block. It didn't work. 1.8.4 had 23,818 such signatures and 1.8.5 had 23,865, p = 0.825, and the bootstrap interval for the difference crossed zero. Part of the reason is drift: block medians in the 1.8.5 run moved over 532,961 cycles, twice the 267,722 of the 1.8.4 run.

Centering on the median of the whole run instead shows the difference clearly. Below median minus 200,000 cycles there are 11,507 signatures in 1.8.4 and 2,771 in 1.8.5. Below median minus 300,000 there are 406 in 1.8.4 and none at all in 1.8.5. All bucket counts and the planned test are in [contrast.json](work/logs/contrast.json). I kept both rankings, block-relative and raw, and tried both in the lattice.

## The lattice

For each signature, `t_i = r_i s_i^-1 mod n` and `a_i = z_i s_i^-1 mod n`, so `k_i = a_i + t_i x mod n` with `x` the private scalar. If the fastest signatures really have short nonces, this is a Hidden Number Problem and a Boneh-Venkatesan style embedding solves it.

The setting that worked assumes `k_i < floor(n/64)`, i.e. 6 leading zero bits, centered at `c = floor(floor(n/64)/2)` with the nonce coordinates scaled by 128. The basis has `128n` on the diagonal for the nonces, one row with `128t_i` and a 1 in the key column, and the embedding row with `128(a_i - c)` and `n` in the last column. With 56 signatures that is a 58-dimensional lattice over the P-256 order `0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551`. [hnp.py](tools/hnp.py) builds it, runs LLL (delta 0.99) and then BKZ, and checks every candidate key against the saved public point. Parameters are in [lattice-parameters.json](work/logs/lattice-parameters.json).

The grid: `d` (signatures used) from 56 to 176, `l` (assumed zero bits) from 6 down to 2, BKZ block size 15, 20, 25 and 30, skipping anything with `d*l < 320`.

Block-relative ranking went through all 156 settings and never matched. Raw ranking missed with BKZ-15 and found the key on the next try, `d=56, l=6, BKZ-20`, in 4.772 seconds including reading the CSV. 56 was the smallest `d` in the grid, so fewer signatures might also work. Every attempt is logged in [hnp-1.8.4-block.jsonl](work/logs/hnp-1.8.4-block.jsonl) and [hnp-1.8.4-raw.jsonl](work/logs/hnp-1.8.4-raw.jsonl).

## Checking it

Only after the match did [verify.py](tools/verify.py) open the sealed key. The recovered scalar matches it completely. I signed 1,000 new digests with the recovered key and libgcrypt 1.8.4 accepted all of them. [verify.json](work/logs/verify.json) keeps only the first and last bytes of the key.

With the real key in hand I could also see why block ranking failed. All 56 of the raw-fastest signatures had `k < n/64`. Only 33 of the 56 block-fastest did. For comparison, 68 of the first 5,000 signatures fall under that bound by chance.

## 1.8.5

Same procedure on 1.8.5 with a new key: 500,000 signatures, 1,000 spot checks all valid. Raw ranking ran all 156 settings in 175.287 seconds and block ranking in 174.845 seconds, with no key from either ([raw log](work/logs/hnp-1.8.5-raw.jsonl), [block log](work/logs/hnp-1.8.5-block.jsonl)). Nothing in the 1.8.5 capture is faster than median minus 300,000 cycles. The nonce audit says the same thing: 0 of the 56 raw-fastest and 1 of the 56 block-fastest signatures have a short nonce, against 73 in the first 5,000. This only shows that this attack, with this grid, fails on this capture. It is what you'd expect once the loop no longer depends on the nonce length.

## For anyone testing their own ECDSA code

Feed the scalar multiplication secret scalars with known numbers of leading zero bits, time it many times with fixed affinity, and run a statistical test on the fast tail specifically. The runtime should not depend on the scalar's bit length at all. A small random sample is easy to fool here, because the useful signal sits in a tail of a few hundred out of half a million.

## Running it

`tools/bootstrap.sh` installs the packages and a Python venv under `$MINERVA_HOME` (default `~/.minerva`). `tools/fetch-build.sh` downloads and checks the libgcrypt and libgpg-error archives and builds both versions into `build/`, then `tools/compile-signer.sh` builds the signer against each. `tools/collect.sh 1.8.4 500000` makes the key and records the timings on core 2, so change the taskset line for your machine. `tools/run-attack.sh 1.8.4 raw 3600` runs the grid, and `tools/verify.py` compares the result with the sealed key. The full 500,000-row captures are too big for git; `work/sigs/` has a 5,000-row sample of each.

## References

[1] Jan Jancar, Vladimir Sedlacek, Petr Svenda, Marek Sys, "Minerva: The curse of ECDSA nonces," IACR Transactions on Cryptographic Hardware and Embedded Systems 2020(4), 281-308. https://eprint.iacr.org/2020/728

[2] CVE-2019-13627. https://nvd.nist.gov/vuln/detail/CVE-2019-13627

Adil Alperen Ciftci, @AlperenBeyin
