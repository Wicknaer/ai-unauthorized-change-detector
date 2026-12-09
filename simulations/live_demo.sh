#!/usr/bin/env bash
# Live demo of the running lab, step by step (final presentation).
#
#   bash simulations/live_demo.sh            # pause before every step (press Enter)
#   bash simulations/live_demo.sh -y         # run every step without pausing
#   bash simulations/live_demo.sh -y 4 7     # run only steps 4 and 7
#
# Start the lab first:  docker compose -f docker/docker-compose.yml up -d
#
#  1  lab status: containers, signed baseline, heartbeat
#  2  legitimate ChromaDB write through its API          -> INFO only, writer "chroma" (T-04)
#  3  one byte changed in a model weight file            -> CRITICAL (T-01)
#  4  poisoned row appended to a training data set       -> HIGH (T-02)
#  5  row injected into the ChromaDB file with sqlite3   -> HIGH, writer "sqlite3" (T-03)
#  6  content changed, modification time restored        -> HIGH, the hash still differs (T-08)
#  7  authorized model update in maintenance mode        -> no alert, baseline renewed (T-12)
#  8  attacks on the agent: baseline and log tampering   -> CRITICAL / broken chain (T-11, T-15)
#  9  agent stopped by the attacker                      -> watchdog CRITICAL in <= 2 min (T-10)
# 10  report: alerts of the last hour, CSV export, remote copy of the log (FR-15, FR-18, SR-06)
set -uo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1   # Git Bash on Windows: keep container paths as they are

DC="docker compose -f docker/docker-compose.yml"
LOG=/var/lib/fimagent/alerts.jsonl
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
PAUSE=1
[ "${1:-}" = "-y" ] && { PAUSE=0; shift; }
ONLY=" $* "

B=$'\033[1m'; C=$'\033[36m'; R=$'\033[0m'
now_ms() { date +%s%3N; }
step() { # step <n> <title>
  CUR="$1"
  [ "$ONLY" != "  " ] && [[ "$ONLY" != *" $1 "* ]] && return 1
  echo; echo "${B}== Step $1: $2${R}"
  if [ "$PAUSE" = 1 ]; then read -r -p "   (Enter to run) " _ </dev/tty; fi
  return 0
}
run() { echo "${C}\$ $*${R}"; "$@"; }
attack() { echo "${C}\$ [attacker container] $*${R}"; $DC exec -T attacker "$@" | grep -v '^@@'; }
records() { # records <since-ms> [types]: what the agent logged since then
  echo "   agent log:"
  $DC exec -T agent tail -n 400 "$LOG" | "$PY" simulations/show_records.py "$1" "${2:-detection,integrity,maintenance,baseline}" --color
}

$DC ps --status running --services 2>/dev/null | grep -qx agent || {
  echo "The lab is not running. Start it with:  $DC up -d"; exit 1; }

# A running T-14 false-alarm test would count the demo's attacks as false alarms: stop it first.
if bash simulations/run_t14.sh status >/dev/null 2>&1; then
  echo "${B}The T-14 long run is still going: stopping it and saving its report first.${R}"
  bash simulations/run_t14.sh stop
fi

if step 1 "lab status"; then
  run $DC ps --format 'table {{.Service}}\t{{.Status}}'
  echo
  run $DC exec -T agent fimagent status
  echo "   The agent sees /data read-only; the attacker container can write to it."
  # Accept leftovers of earlier demo runs, so this run starts from a clean baseline.
  $DC exec -T agent fimagent rebaseline -by presenter -reason "start of the live demo" >/dev/null
  echo "   Baseline renewed for this demo (logged as an authorized action)."
fi

if step 2 "legitimate ChromaDB write through the API (UC-04, T-04)"; then
  t=$(now_ms)
  echo "${C}\$ [ai-app container] python legit_chroma.py add${R}"
  $DC exec -T ai-app python - add < simulations/legit_chroma.py | grep -v '^@@'
  sleep 2
  records "$t"
  echo "   Expected: INFO only - the writer is the whitelisted ChromaDB server process."
fi

if step 3 "one byte changed in a model weight file (T-01)"; then
  t=$(now_ms)
  attack bash /simulations/attacks.sh t01 /data
  sleep 2
  records "$t"
  echo "   Expected: CRITICAL, with the old and new SHA-256 and the PID of the writer (dd exits so fast"
  echo "   that its name is sometimes gone from /proc before the agent reads it)."
fi

if step 4 "poisoned row appended to a training data set (T-02)"; then
  t=$(now_ms)
  attack bash /simulations/attacks.sh t02 /data /data/datasets/imdb_train.jsonl
  sleep 2
  records "$t"
fi

if step 5 "row injected straight into the ChromaDB database with sqlite3 (T-03)"; then
  t=$(now_ms)
  attack bash /simulations/attacks.sh t03 /data
  sleep 2
  records "$t"
  echo "   Same file as step 2, but this time the writer is sqlite3, not the ChromaDB server."
fi

if step 6 "content changed, modification time restored with touch -r (T-08)"; then
  t=$(now_ms)
  attack bash /simulations/attacks.sh t08 /data /data/datasets/imdb_test.jsonl
  sleep 2
  records "$t"
  echo "   The agent decides on the SHA-256 hash, so a faked mtime does not hide the change."
fi

if step 7 "authorized model update in maintenance mode (UC-03, T-12)"; then
  t=$(now_ms)
  run $DC exec -T agent fimagent maintenance on -by ml-engineer -reason "deploy fine-tuned model v2"
  attack sh -c 'cp /data/models/gpt2-124m.safetensors /data/models/gpt2-finetuned-v2.safetensors && echo "new model copied"'
  sleep 2
  run $DC exec -T agent fimagent maintenance off -by ml-engineer
  sleep 3
  records "$t"
  echo "   Expected: INFO records only; the new model is part of the renewed, signed baseline."
fi

if step 8 "attacks on the agent itself: forge the baseline, edit the alert log (T-11, T-15)"; then
  echo "   a) From the attacker container the agent's state does not even exist:"
  attack sh -c 'ls /var/lib/fimagent 2>&1 || true'
  echo "   b) An insider inside the agent container edits the signed baseline:"
  t=$(now_ms)
  $DC exec -T agent sh -c 'cp -p /var/lib/fimagent/baseline.json /tmp/baseline.bak && sed -i "s/\"created_by\": \"[^\"]*\"/\"created_by\": \"attacker\"/" /var/lib/fimagent/baseline.json'
  sleep 4
  records "$t" integrity
  $DC exec -T agent sh -c 'cp -p /tmp/baseline.bak /var/lib/fimagent/baseline.json'
  echo "   (original baseline put back)"
  echo "   c) The insider downgrades a CRITICAL alert in the log to INFO:"
  line=$($DC exec -T agent sh -c "grep -n '\"severity\":\"CRITICAL\"' $LOG | tail -1 | cut -d: -f1" | tr -d '\r')
  $DC exec -T agent sh -c "sed -i '${line}s/\"severity\":\"CRITICAL\"/\"severity\":\"INFO\"/' $LOG"
  run $DC exec -T agent fimagent verify-log
  $DC exec -T agent sh -c "sed -i '${line}s/\"severity\":\"INFO\"/\"severity\":\"CRITICAL\"/' $LOG"
  echo "   (edit reverted)"
  run $DC exec -T agent fimagent verify-log
fi

if step 9 "the attacker stops the agent (T-10, takes about 2 minutes)"; then
  t=$(now_ms)
  run $DC stop agent
  attack sh -c 'echo "{\"text\":\"written while the agent was down\",\"label\":1}" >> /data/datasets/imdb_train.jsonl && echo "data set poisoned while the agent is down"'
  echo "   Waiting for the external watchdog (alert after 2 missed heartbeats = 120 s)..."
  for _ in $(seq 1 36); do
    $DC exec -T watchdog tail -n 400 /var/log/fimwatch/watchdog.jsonl | "$PY" simulations/show_records.py "$t" integrity |
      grep -q heartbeat_missed && break
    sleep 5
  done
  echo "   watchdog log:"
  $DC exec -T watchdog tail -n 400 /var/log/fimwatch/watchdog.jsonl | "$PY" simulations/show_records.py "$t" integrity --color
  t2=$(now_ms)
  run $DC start agent
  sleep 8
  records "$t2"
  echo "   On restart the agent reports the monitoring gap and its start-up scan finds the change."
fi

if step 10 "reporting and the remote copy of the log (UC-06)"; then
  run $DC exec -T agent fimagent report -since 1h -min HIGH -type detection,integrity
  run $DC exec -T agent fimagent report -since 1h -min HIGH -format csv -out /tmp/alerts.csv
  $DC cp agent:/tmp/alerts.csv results/demo_alerts.csv >/dev/null && echo "   CSV copied to results/demo_alerts.csv"
  echo "   Every record is also forwarded over syslog to the log-collector container:"
  run $DC exec -T log-collector sh -c 'wc -l < /var/log/fimremote/remote.jsonl'
  run $DC exec -T agent fimagent verify-log
fi
echo
echo "${B}Demo finished.${R}"
