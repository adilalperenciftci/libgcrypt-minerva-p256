#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
ver="$1"
count="$2"
case "$ver" in
    1.8.4) private="$root/sealed/priv.txt" ;;
    1.8.5) private="$root/sealed/priv-1.8.5.txt" ;;
    *)
        printf 'Expected libgcrypt 1.8.4 or 1.8.5\n' >&2
        exit 2
        ;;
esac
public="$root/work/public-$ver.txt"
csv="$root/work/sigs/$ver.csv"
nice -n -10 taskset -c 2 "$root/build/signer-$ver" "$count" \
    "$private" "$public" "$csv" > "$root/work/logs/signer-$ver.log" 2>&1
"${MINERVA_HOME:-$HOME/.minerva}/venv/bin/python" "$root/tools/check_public.py" \
    "$public" "$csv" --limit 1000 > "$root/work/logs/public-check-$ver.log"
if [[ "$ver" == 1.8.4 ]]; then
    "${MINERVA_HOME:-$HOME/.minerva}/venv/bin/python" "$root/tools/timing.py" \
        "$csv" "$root/work/logs/timing-$ver.json" \
        --plot "$root/artifacts/timing-hist.png" \
        > "$root/work/logs/timing-$ver-summary.log"
else
    "${MINERVA_HOME:-$HOME/.minerva}/venv/bin/python" "$root/tools/timing.py" \
        "$csv" "$root/work/logs/timing-$ver.json" \
        > "$root/work/logs/timing-$ver-summary.log"
fi
