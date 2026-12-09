#!/usr/bin/env bash
# Live, read-only view of what the agent logs (safe to run during the T-14 long run).
#
#   bash simulations/watch_agent.sh            # detections, heartbeats and scan summaries
#   bash simulations/watch_agent.sh all        # every record type
#
# Ctrl+C to stop.
set -uo pipefail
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
[ -n "$PY" ] || { echo "Python 3 is needed on this computer (python.org)"; exit 1; }
TYPES="detection,heartbeat,summary,integrity,baseline,maintenance"
[ "${1:-}" = "all" ] && TYPES="$TYPES,event,agent"
echo "Following /var/lib/fimagent/alerts.jsonl in the agent container (Ctrl+C to stop)"
$DC exec -T agent tail -n 5 -f /var/lib/fimagent/alerts.jsonl | "$PY" -u simulations/show_records.py 0 "$TYPES" --color
