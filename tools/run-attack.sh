#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
ver="$1"
selection="$2"
budget="$3"
replay=""
if [[ $# -ge 4 ]]; then replay="$4"; fi
set -- --csv "$root/work/sigs/$ver.csv" \
    --public "$root/work/public-$ver.txt" \
    --version "$ver" \
    --selection "$selection" \
    --log "$root/work/logs/hnp-$ver-$selection.jsonl" \
    --recovered "$root/sealed/recovered-$ver.txt" \
    --win "$root/work/logs/win-$ver.json" \
    --max-seconds "$budget"
if [[ -n "$replay" ]]; then set -- "$@" --replay "$replay"; fi
"${MINERVA_HOME:-$HOME/.minerva}/venv/bin/python" "$root/tools/hnp.py" "$@" \
    > "$root/work/logs/hnp-$ver-$selection.stdout.log" 2>&1
if [[ -f "$root/work/logs/win-$ver.json" ]]; then
    echo "$ver $selection: key recovered, see work/logs/win-$ver.json"
else
    echo "$ver $selection: no key"
fi
