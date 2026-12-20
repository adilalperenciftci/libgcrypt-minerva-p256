#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
src=${MINERVA_HOME:-$HOME/.minerva}/src
obj=${MINERVA_HOME:-$HOME/.minerva}/obj
export GNUPGHOME=${MINERVA_HOME:-$HOME/.minerva}/gnupg
export CFLAGS='-O2 -std=gnu11'
mkdir -p "$src" "$obj" "$GNUPGHOME"
chmod 700 "$GNUPGHOME"

for key in signature_key.asc old-signature-keys.asc; do
    if [[ "$key" == signature_key.asc ]]; then
        url=https://gnupg.org/signature_key.asc
    else
        url=https://gnupg.org/devel/old-signature-keys.asc
    fi
    curl --fail --location --silent --show-error --retry 3 "$url" -o "$root/build/$key"
done
gpg --batch --import "$root/build/signature_key.asc" "$root/build/old-signature-keys.asc" > "$root/work/logs/key-import.log" 2>&1

: > "$root/build/SHA256SUMS"
: > "$root/work/logs/source-auth.log"
for ver in 1.8.4 1.8.5; do
    name="libgcrypt-$ver.tar.bz2"
    url="https://gnupg.org/ftp/gcrypt/libgcrypt/$name"
    curl --fail --location --silent --show-error --retry 3 "$url" -o "$root/build/$name"
    curl --fail --location --silent --show-error --retry 3 "$url.sig" -o "$root/build/$name.sig"
    sha256sum "$root/build/$name" | sed "s#  $root/build/#  #" >> "$root/build/SHA256SUMS"
    {
        printf 'version=%s\n' "$ver"
        sha256sum "$root/build/$name"
        gpg --batch --status-fd 1 --verify "$root/build/$name.sig" "$root/build/$name"
    } >> "$root/work/logs/source-auth.log" 2>&1
done
name=libgpg-error-1.35.tar.bz2
url="https://gnupg.org/ftp/gcrypt/libgpg-error/$name"
curl --fail --location --silent --show-error --retry 3 "$url" -o "$root/build/$name"
curl --fail --location --silent --show-error --retry 3 "$url.sig" -o "$root/build/$name.sig"
sha256sum "$root/build/$name" | sed "s#  $root/build/#  #" >> "$root/build/SHA256SUMS"
{
    printf 'version=libgpg-error-1.35\n'
    sha256sum "$root/build/$name"
    gpg --batch --status-fd 1 --verify "$root/build/$name.sig" "$root/build/$name"
} >> "$root/work/logs/source-auth.log" 2>&1
(cd "$root/build" && sha256sum --check SHA256SUMS) >> "$root/work/logs/source-auth.log" 2>&1

tar -xjf "$root/build/libgpg-error-1.35.tar.bz2" -C "$src"
mkdir -p "$obj/libgpg-error-1.35"
gpg_error_prefix="$root/build/libgpg-error-1.35"
(
    cd "$obj/libgpg-error-1.35"
    if [[ -f Makefile ]]; then make clean; fi
    "$src/libgpg-error-1.35/configure" --prefix="$gpg_error_prefix"
    make -j8
    make install
) > "$root/work/logs/build-gpg-error.log" 2>&1
export PATH="$gpg_error_prefix/bin:$PATH"
export LD_LIBRARY_PATH="$gpg_error_prefix/lib:${LD_LIBRARY_PATH:-}"
for ver in 1.8.4 1.8.5; do
    name="libgcrypt-$ver"
    tar -xjf "$root/build/$name.tar.bz2" -C "$src"
    mkdir -p "$obj/$name"
    prefix="$root/build/$name"
    (
        cd "$obj/$name"
        "$src/$name/configure" --prefix="$prefix" --disable-doc
        make -j8
        make install
    ) > "$root/work/logs/build-$ver.log" 2>&1
    "$prefix/bin/libgcrypt-config" --version > "$root/work/logs/version-$ver.txt"
    printf '%s: %s\n' "$ver" "$(cat "$root/work/logs/version-$ver.txt")" >> "$root/work/logs/build-status.txt"
done
