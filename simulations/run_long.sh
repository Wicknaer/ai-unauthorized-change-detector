#!/usr/bin/env bash
# Long-running lab tests that do not fit the repeated experiment (WP6):
#
#   T-09  mmap writes: no kernel event, must be caught by the periodic full scan (<= 5 min)
#   T-13  event storm: N files written at the same time, none may be lost
#   T-14  normal workload: legitimate ChromaDB adds and queries for M minutes, count false alarms
#
#   bash simulations/run_long.sh [OUT_DIR] [STORM_FILES] [WORKLOAD_MINUTES]
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1   # Git Bash on Windows: keep container paths as they are

OUT="${1:-results/long-$(date +%Y%m%d-%H%M%S)}"
FILES="${2:-1000}"
MINUTES="${3:-20}"
DC="docker compose -f docker/docker-compose.yml"
# A working Python 3: on Windows "python3" can be the Microsoft Store stub and "py" can point
# at a removed version, so try each candidate, then every interpreter the py launcher lists.
PY=""; for c in python3 python py; do command -v "$c" >/dev/null && "$c" -c "" >/dev/null 2>&1 && { PY="$c"; break; }; done
if [ -z "$PY" ] && command -v py >/dev/null; then
  while read -r c; do [ -n "$c" ] && "$c" -c "" >/dev/null 2>&1 && { PY="$c"; break; }; done \
    < <(py -0p 2>/dev/null | tr -d '\r' | sed -n 's/^.* \([A-Za-z]:.*.exe\)$/\1/p')
fi
if [ -z "$PY" ]; then  # interpreters installed from python.org
  for c in "${LOCALAPPDATA:-/nonexistent}"/Programs/Python/Python3*/python.exe "/c/Program Files"/Python3*/python.exe; do
    [ -f "$c" ] && "$c" -c "" >/dev/null 2>&1 && { PY="$c"; break; }
  done
fi
mkdir -p "$OUT"
TRUTH="$OUT/truth.txt"
: > "$TRUTH"
start_ms=$(date +%s%3N)

echo "T-09 mmap writes on three files, waiting for the next periodic scan (<= 5 min)"
for f in /data/models/gpt2-124m.safetensors /data/synthetic/synthetic_100m.bin /data/datasets/imdb_test.jsonl; do
  $DC exec -T attacker bash /simulations/attacks.sh t09 /data "$f" | grep '^@@' >> "$TRUTH"
done
for _ in $(seq 1 400); do
  found=0
  for f in gpt2-124m.safetensors synthetic_100m.bin imdb_test.jsonl; do
    $DC exec -T agent sh -c "grep '\"source\":\"scan\"' /var/lib/fimagent/alerts.jsonl | grep -q '$f'" && found=$((found+1))
  done
  [ "$found" -eq 3 ] && break
  sleep 1
done
echo "  mmap changes found by a scan: $found / 3"

echo "T-13 event storm: $FILES files at once"
$DC exec -T attacker bash /simulations/attacks.sh storm /data "$FILES" | grep '^@@' >> "$TRUTH"
sleep 15

echo "T-14 normal workload: $MINUTES min of legitimate ChromaDB traffic (adds and queries every 2 s)"
w_start=$(date +%s%3N)
$DC exec -T ai-app python - workload $((MINUTES * 60)) 2 < simulations/legit_chroma.py | grep '^@@' >> "$TRUTH"
w_end=$(date +%s%3N)
sleep 3

end_ms=$(date +%s%3N)
$DC cp agent:/var/lib/fimagent/alerts.jsonl "$OUT/alerts.jsonl" >/dev/null
echo "$start_ms $end_ms" > "$OUT/window.txt"
echo "$w_start $w_end" > "$OUT/workload_window.txt"
"$PY" simulations/measure.py "$TRUTH" "$OUT/alerts.jsonl" --window "$start_ms" "$end_ms" --out "$OUT"
