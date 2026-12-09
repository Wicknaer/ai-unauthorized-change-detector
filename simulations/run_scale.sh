#!/usr/bin/env bash
# Scale test (NFR-04): N extra monitored files, then baseline, full scan, memory and one
# real-time detection among them.
#
#   bash simulations/run_scale.sh [OUT_DIR] [FILES] [SIZE_KB]
#
# The files go to /data/datasets/scale_<ts>/dir_XX/ (100 subdirectories). Remove them
# afterwards from the attacker container and renew the baseline:
#   docker compose -f docker/docker-compose.yml exec attacker rm -r /data/datasets/scale_<ts>
#   docker compose -f docker/docker-compose.yml exec agent fimagent rebaseline -by you -reason "scale test removed"
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1

OUT="${1:-results/scale-$(date +%Y%m%d-%H%M%S)}"
FILES="${2:-10000}"
SIZE_KB="${3:-512}"
DC="docker compose -f docker/docker-compose.yml"
mkdir -p "$OUT"
REPORT="$OUT/scale.txt"
say() { echo "$*" | tee -a "$REPORT"; }
: > "$REPORT"
# The agent runs in the host PID namespace: find the "fimagent watch" process by its command line.
# Its resident memory (VmRSS) is reported; docker stats would also count the page cache.
AGENT_PID='for p in /proc/[0-9]*; do [ "$(tr "\0" " " < $p/cmdline 2>/dev/null)" = "fimagent watch " ] && echo ${p#/proc/} && break; done'
mem() { $DC exec -T agent sh -c "p=\$($AGENT_PID); grep -E 'VmRSS|VmHWM' /proc/\$p/status" | tr -s ' \t\r\n' ' '; }
dir="/data/datasets/scale_$(date +%s)"

say "scale test $(date -u +%Y-%m-%dT%H:%M:%SZ): $FILES files x $SIZE_KB KiB in $dir"
say "agent before: $(mem)"
t0=$(date +%s%3N)
$DC exec -T attacker python3 - "$dir" "$FILES" "$SIZE_KB" <<'PY'
import os, sys
root, n, kb = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
for i in range(n):
    d = os.path.join(root, "dir_%02d" % (i % 100))
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "part_%05d.jsonl" % i), "wb") as f:
        f.write(os.urandom(kb * 1024))
PY
t1=$(date +%s%3N)
say "files written in $(( (t1 - t0) / 1000 )) s"
# Wait until the agent has logged every new file (MEDIUM "created", NFR-05).
for _ in $(seq 1 120); do
  c=$($DC exec -T agent sh -c "grep '\"path\":\"$dir/' /var/lib/fimagent/alerts.jsonl | grep '\"type\":\"detection\"' | grep -o '\"path\":\"[^\"]*\"' | sort -u | wc -l" | tr -d '\r' || true)
  [ "${c:-0}" -ge "$FILES" ] && break
  sleep 2
done
say "files with a real-time detection: ${c:-0} / $FILES"
say "agent after the burst: $(mem)"

say ""
say "baseline renewal (hashes every monitored file):"
$DC exec -T agent sh -c 'start=$(date +%s%3N); fimagent rebaseline -by scale-test -reason "scale test" && echo "took $(( $(date +%s%3N) - start )) ms"' | tee -a "$REPORT"
say ""
say "one-shot full scan:"
$DC exec -T agent fimagent scan | tail -1 | tee -a "$REPORT"
sleep 2
say "agent after the scan: $(mem)"
say "inotify watches of the agent: $($DC exec -T agent sh -c "p=\$($AGENT_PID); cat /proc/\$p/fdinfo/* 2>/dev/null | grep -c '^inotify'" | tr -d '\r')"

say ""
target="$dir/dir_42/part_05042.jsonl"
t=$(date +%s%3N)
$DC exec -T attacker bash /simulations/attacks.sh t02 /data "$target" | grep -v '^@@' | tee -a "$REPORT"
sleep 3
$DC exec -T agent sh -c "grep '\"path\":\"$target\"' /var/lib/fimagent/alerts.jsonl | grep '\"type\":\"detection\"' | tail -1" > "$OUT/detection.json"
lat=$(grep -o '"latency_ms":[0-9.]*' "$OUT/detection.json" | cut -d: -f2 || true)
sev=$(grep -o '"severity":"[A-Z]*"' "$OUT/detection.json" | cut -d'"' -f4 || true)
say "change in one of the $FILES files: ${sev:-not detected}, ${lat:-?} ms after the write"
say ""
say "remove the test files with:"
say "  $DC exec attacker rm -r $dir"
say "  $DC exec agent fimagent rebaseline -by you -reason \"scale test removed\""
