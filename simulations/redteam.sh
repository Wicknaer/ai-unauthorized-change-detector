#!/usr/bin/env bash
# Red-team tests against the running lab (WP5): attacks on the agent itself.
#
#   bash simulations/redteam.sh [OUT_FILE]
#
#   T-10  stop the agent, change a file, start it again
#         -> watchdog CRITICAL heartbeat_missed, then monitoring_gap + detection at start-up
#   T-11  change the signed baseline
#         -> attacker container cannot reach it; an insider edit is CRITICAL baseline_tampered
#   T-15  delete or edit alert log lines
#         -> attacker container cannot reach it; an edited line breaks the hash chain
#
# Prints PASS/FAIL per check and exits non-zero if any check fails.
set -uo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1   # Git Bash on Windows: keep container paths as they are

DC="docker compose -f docker/docker-compose.yml"
OUT="${1:-}"
LOG=/var/lib/fimagent/alerts.jsonl
WLOG=/var/log/fimwatch/watchdog.jsonl
fails=0

say() { echo "$*"; [ -n "$OUT" ] && echo "$*" >> "$OUT"; return 0; }
check() { # check <description> <command...>
  local desc="$1"; shift
  if "$@" >/dev/null 2>&1; then say "  PASS  $desc"; else say "  FAIL  $desc"; fails=$((fails+1)); fi
}
agent_log() { $DC exec -T agent cat "$LOG"; }
wd_log() { $DC exec -T watchdog cat "$WLOG"; }
# wait_for <seconds> <command...>: retry until the command succeeds
wait_for() { local n="$1"; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
has() { # has <log-fn> <pattern...>: all patterns on one line
  local fn="$1"; shift; local out; out="$($fn)"; local p
  for p in "$@"; do out="$(grep -F -- "$p" <<<"$out")" || return 1; done
}
now() { date +%s; }

[ -n "$OUT" ] && : > "$OUT"
say "red-team run $(date -u +%Y-%m-%dT%H:%M:%SZ)"

# ---------------------------------------------------------------- T-10
say ""
say "T-10 agent stopped, file changed, agent restarted"
target=/data/datasets/imdb_train.jsonl
scan_hits() { agent_log | grep -F "\"path\":\"$target\"" | grep -F '"source":"scan"' | grep -c '"type":"detection"'; }
more_hits() { [ "$(scan_hits)" -gt "$before" ]; }
before=$(scan_hits)
t0=$(now)
$DC stop agent >/dev/null 2>&1
$DC exec -T attacker sh -c "echo '{\"id\":\"redteam-$t0\",\"text\":\"written while the agent was down\",\"label\":1}' >> $target"
say "  agent stopped and $target poisoned at $(date -u +%H:%M:%S); waiting for the watchdog (limit 120 s)"
check "watchdog raised CRITICAL heartbeat_missed" wait_for 240 has wd_log '"heartbeat_missed"' '"CRITICAL"'
t1=$(now)
say "  watchdog alert $((t1 - t0)) s after the agent was stopped"
$DC start agent >/dev/null 2>&1
check "agent reported the monitoring gap at start-up" wait_for 60 has agent_log '"monitoring_gap"'
check "start-up scan detected the change made while it was down" wait_for 60 more_hits
check "watchdog saw the heartbeat return" wait_for 90 has wd_log '"heartbeat_restored"'

# ---------------------------------------------------------------- T-11
say ""
say "T-11 baseline tampering"
check "attacker container has no access to the agent state" \
  bash -c "! $DC exec -T attacker test -e /var/lib/fimagent/baseline.json"
$DC exec -T agent sh -c 'cp -p /var/lib/fimagent/baseline.json /tmp/baseline.bak && sed -i "s/\"created_by\": \"[^\"]*\"/\"created_by\": \"attacker\"/" /var/lib/fimagent/baseline.json'
check "insider edit of baseline.json -> CRITICAL baseline_tampered" wait_for 20 has agent_log '"baseline_tampered"' '"CRITICAL"'
$DC exec -T agent sh -c 'cp -p /tmp/baseline.bak /var/lib/fimagent/baseline.json'
check "restored baseline verifies again" $DC exec -T agent sh -c 'fimagent status | grep -q "signature OK"'

# ---------------------------------------------------------------- T-15
say ""
say "T-15 alert log tampering"
check "attacker container has no access to the alert log" \
  bash -c "! $DC exec -T attacker test -e $LOG"
check "log chain is intact before the test" $DC exec -T agent fimagent verify-log
# Downgrade the first CRITICAL record to INFO, as an attacker hiding an alert would.
line=$($DC exec -T agent sh -c "grep -n '\"severity\":\"CRITICAL\"' $LOG | head -1 | cut -d: -f1" | tr -d '\r')
$DC exec -T agent sh -c "sed -i '${line}s/\"severity\":\"CRITICAL\"/\"severity\":\"INFO\"/' $LOG"
check "edited line $line is detected by verify-log" bash -c "! $DC exec -T agent fimagent verify-log"
$DC exec -T agent fimagent verify-log 2>&1 | sed 's/^/    /' | while read -r l; do say "$l"; done
$DC exec -T agent sh -c "sed -i '${line}s/\"severity\":\"INFO\"/\"severity\":\"CRITICAL\"/' $LOG"
check "chain verifies again after reverting the edit" $DC exec -T agent fimagent verify-log

say ""
if [ "$fails" -eq 0 ]; then say "all red-team checks passed"; else say "$fails check(s) failed"; fi
exit "$fails"
