# Lab results (week 8): red team and two-stage alerting

Same lab and data set as [week 7](../week7/README.md), now with the external watchdog
service and the first-stage "change observed" record. The baseline was renewed before the
run (`fimagent rebaseline`), so earlier experiments do not show up as deviations.

## Red-team tests (WP5)

```bash
bash simulations/redteam.sh results/week8/redteam.txt
```

Full output: [`redteam.txt`](redteam.txt). **11 / 11 checks passed.**

| Test | Attack | Result |
|---|---|---|
| T-10 | Stop the agent, poison `imdb_train.jsonl`, start the agent | Watchdog CRITICAL `heartbeat_missed` **109 s** after the stop (limit: 2 × 60 s heartbeats); on restart `monitoring_gap` and the start-up scan detected the poisoned file; watchdog logged `heartbeat_restored` |
| T-11 | Change the signed baseline | The attacker container has no access to `agent-state`; an insider edit of `baseline.json` was CRITICAL `baseline_tampered` within the 2 s state poll |
| T-15 | Hide an alert by editing the log | The attacker container has no access to the log; downgrading a CRITICAL line to INFO broke the hash chain at exactly that line (`verify-log`) |

## Two-stage alerting (NFR-01)

`bash simulations/run_experiment.sh 10 results/week8` – files: [`summary.md`](summary.md),
[`per_attack.csv`](per_attack.csv).

The agent now logs an INFO `change_observed` record the moment the kernel reports a write, and
the verified detection (with severity and hashes) after the 500 ms debounce.

| | p50 | p95 | Target |
|---|---|---|---|
| First-stage record after the write (110 writes) | 0 ms | 1 ms | ≤ 200 ms (NFR-01) |
| Verified detection, files < 100 MB | 499–560 ms | ≤ 564 ms | ≤ 1 s (NFR-02) |
| Verified detection, 1 GB file | 1102 ms | 1147 ms | – |

The kernel often reports a write before the attack script has finished it, so the measured
first-stage latency is clamped at 0. Detection results are the same as in week 7:
**100 / 100 attacks detected, 0 false alarms on 10 legitimate ChromaDB writes.**

## Not covered yet

* Append-only alert log (`chattr +a`, SR-06): conflicts with log rotation, which renames the
  file; remote syslog forwarding is the planned alternative.
* 30-repetition run, T-09 (mmap), T-13 (event storm), T-14 (long false-alarm run): week 9.
