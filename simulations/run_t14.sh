#!/usr/bin/env bash
# T-14 / NFR-07: false alarms under a long normal workload, interruption tolerant.
#
#   bash simulations/run_t14.sh start [HOURS]   # default 24; runs detached inside ai-app
#   bash simulations/run_t14.sh report [OUT]    # results so far (works while it runs)
#   bash simulations/run_t14.sh stop [OUT]      # stop the workload and write the final report
#   bash simulations/run_t14.sh status          # exit code 0 while the workload runs
#
# The workload (legitimate ChromaDB adds and queries every 2 s through the HTTP API) runs with
# "docker compose exec -d", so it keeps going when this terminal closes. Every write is
# appended to /tmp/t14_truth.txt in the ai-app container as it happens, so a report can be
# made at any time and an interruption only shortens the measured window.
#
# A false alarm is any detection or integrity alert (MEDIUM or above) logged during the window.
# Do not run attacks or the live demo while it runs: they would be counted as false alarms.
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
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
[ -n "$PY" ] || { echo "Python 3 is needed on this computer"; exit 1; }
CMD="${1:-report}"

# ai-app has no ps/pgrep: look through /proc. "[.]" keeps this shell from matching itself.
FIND='for p in /proc/[0-9]*; do tr "\0" " " < $p/cmdline 2>/dev/null | grep -q "legit_chroma[.]py workload" && echo ${p#/proc/}; done'
running() { [ -n "$($DC exec -T ai-app sh -c "$FIND" | tr -d '\r')" ]; }

report() {
  local out="${1:-results/final/t14}"
  mkdir -p "$out"
  $DC exec -T ai-app sh -c 'cat /tmp/t14_start /tmp/t14_hours 2>/dev/null' | tr -d '\r' > "$out/window.txt" || true
  [ -s "$out/window.txt" ] || { echo "no T-14 run found in the ai-app container"; exit 1; }
  $DC exec -T ai-app cat /tmp/t14_truth.txt > "$out/truth.txt"
  $DC exec -T agent sh -c 'cat $(ls -r /var/lib/fimagent/alerts.jsonl* )' > "$out/alerts.jsonl"
  local state="finished or stopped"; running && state="still running"
  "$PY" simulations/t14_report.py "$out" "$state" | tee "$out/summary.md"
}

case "$CMD" in
  start)
    HOURS="${2:-24}"
    if running; then echo "a T-14 workload is already running; use 'report' or 'stop'"; exit 1; fi
    $DC cp simulations/legit_chroma.py ai-app:/tmp/legit_chroma.py >/dev/null 2>&1
    $DC exec -T ai-app sh -c "date +%s%3N > /tmp/t14_start && echo $HOURS > /tmp/t14_hours && : > /tmp/t14_truth.txt"
    $DC exec -d ai-app sh -c "python -u /tmp/legit_chroma.py workload $((HOURS * 3600)) 2 >> /tmp/t14_truth.txt 2>/tmp/t14_err.txt"
    sleep 5
    running && echo "T-14 started for $HOURS h (keep the computer awake and Docker running)." ||
      { echo "the workload did not start:"; $DC exec -T ai-app cat /tmp/t14_err.txt; exit 1; }
    ;;
  report) report "${2:-}" ;;
  status) running && echo "T-14 workload running" || { echo "no T-14 workload running"; exit 1; } ;;
  stop)
    $DC exec -T ai-app sh -c "for p in \$($FIND); do kill \$p 2>/dev/null; done; true"
    sleep 2
    report "${2:-}"
    ;;
  *) echo "usage: $0 start [HOURS] | report [OUT] | stop [OUT] | status"; exit 2 ;;
esac
