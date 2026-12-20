#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
for ver in 1.8.4 1.8.5; do
    prefix="$root/build/libgcrypt-$ver"
    gpg_error="$root/build/libgpg-error-1.35"
    gcc -O2 -std=c11 -Wall -Wextra -Werror \
        -I"$prefix/include" -I"$gpg_error/include" \
        "$root/tools/signer.c" -o "$root/build/signer-$ver" \
        -L"$prefix/lib" -L"$gpg_error/lib" \
        -Wl,-rpath,"$prefix/lib" -Wl,-rpath,"$gpg_error/lib" \
        -lgcrypt -lgpg-error
    gcc -O2 -std=c11 -Wall -Wextra -Werror \
        -I"$prefix/include" -I"$gpg_error/include" \
        "$root/tools/libcheck.c" -o "$root/build/libcheck-$ver" \
        -L"$prefix/lib" -L"$gpg_error/lib" \
        -Wl,-rpath,"$prefix/lib" -Wl,-rpath,"$gpg_error/lib" \
        -lgcrypt -lgpg-error
done
