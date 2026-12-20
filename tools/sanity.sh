#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
{
    date -u +%Y-%m-%dT%H:%M:%SZ
    uname -r
    grep -m1 -E 'model name|cpu MHz|flags' /proc/cpuinfo
    for file in /sys/devices/system/cpu/cpu2/cpufreq/scaling_governor \
                /sys/devices/system/cpu/cpu2/cpufreq/scaling_cur_freq; do
        if [[ -r "$file" ]]; then cat "$file"; else printf '%s: unavailable\n' "$file"; fi
    done
    taskset -pc $$
} > "$root/work/logs/environment.log"
if nice -n -10 true > /dev/null 2>&1; then
    priority=raised
else
    priority=normal
fi
if [[ "$priority" == raised ]]; then
    nice -n -10 taskset -c 2 "$root/build/signer-1.8.4" 5000 \
        "$root/sealed/sanity-1.8.4.txt" "$root/work/public-sanity-1.8.4.txt" \
        "$root/work/sigs/sanity-1.8.4.csv" > "$root/work/logs/sanity-signer.log" 2>&1
else
    taskset -c 2 "$root/build/signer-1.8.4" 5000 \
        "$root/sealed/sanity-1.8.4.txt" "$root/work/public-sanity-1.8.4.txt" \
        "$root/work/sigs/sanity-1.8.4.csv" > "$root/work/logs/sanity-signer.log" 2>&1
fi
