#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
src=${MINERVA_HOME:-$HOME/.minerva}/src
diff -u "$src/libgcrypt-1.8.4/cipher/ecc-ecdsa.c" \
    "$src/libgcrypt-1.8.5/cipher/ecc-ecdsa.c" \
    > "$root/work/logs/ecc-ecdsa-fix.diff" || test "$?" -eq 1
diff -u "$src/libgcrypt-1.8.4/mpi/ec.c" \
    "$src/libgcrypt-1.8.5/mpi/ec.c" \
    > "$root/work/logs/ec-mul-fix.diff" || test "$?" -eq 1
diff -u "$src/libgcrypt-1.8.4/cipher/dsa-common.c" \
    "$src/libgcrypt-1.8.5/cipher/dsa-common.c" \
    > "$root/work/logs/dsa-nonce-fix.diff" || test "$?" -eq 1
