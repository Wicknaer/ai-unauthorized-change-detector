# Final week results

Lab on Windows 11 + Docker Desktop (WSL2 back end, 32 logical CPUs), small data set
(GPT-2, 100 MB and 1 GB synthetic files, IMDB, 2,000 SQuAD paragraphs). New this week:
syslog forwarding to a `log-collector` container (FR-15, SR-06), low-priority scans
(NFR-09), a scale test (NFR-04), the live demo script and an interruption-tolerant T-14 run.

## Live demo (`simulations/live_demo.sh`)

A full run before the presentation gave the expected result in every step:

| Step | Scenario | Agent's record |
|---|---|---|
| 2 | Legitimate ChromaDB write through its API (T-04) | INFO, writer `chroma`, 511 ms |
| 3 | One byte changed in the GPT-2 weights (T-01) | CRITICAL, 821 ms |
| 4 | Poisoned row appended to `imdb_train.jsonl` (T-02) | HIGH, writer `bash`, 522 ms |
| 5 | Row injected into `chroma.sqlite3` with sqlite3 (T-03) | HIGH, writer `sqlite3`, 511 ms |
| 6 | Content changed, mtime restored (T-08) | HIGH, writer `touch`, 527 ms |
| 7 | New model copied in maintenance mode (T-12) | INFO only, baseline renewed |
| 8 | Baseline edited / CRITICAL log line downgraded (T-11, T-15) | CRITICAL `baseline_tampered`; `verify-log` broken at that line |
| 9 | Agent stopped, data set poisoned (T-10) | watchdog CRITICAL after 2 min 7 s; `monitoring_gap` and HIGH detection at restart |
| 10 | Report and CSV export | 12 HIGH/CRITICAL records; remote copy holds every record |

## Scale (NFR-04) — `scale/scale.txt`

10,000 extra files of 512 KiB in 100 new subdirectories (11,065 monitored files, 7.1 GiB):

| Measure | Result |
|---|---|
| Files written by the attacker | 10,000 in 13 s |
| Files with a real-time detection | 10,000 / 10,000 |
| Baseline renewal (hashes everything) | 5.2 s |
| One-shot full scan | 4.3 s (≈ 1.7 GB/s) |
| Agent memory | 29 MB before, 69 MB after the burst, peak 75 MB (target ≤ 150 MB) |
| inotify watches | 107 |
| One changed file among the 10,000 | HIGH after 502 ms |

The 50 GB total of the requirement was not tested; the test files were removed afterwards.

## Scan priority (NFR-09) — `priority/`

A stand-in for inference (fixed CPU steps of ~6 ms) ran for 20 s on the same CPU core as
back-to-back full scans (the worst case; on an idle many-core machine they do not compete).

| Agent container CPU weight | Scan | Workload steps | p50 step |
|---|---|---|---|
| 1024 (default) | none | 3,350 | 6.0 ms |
| 1024 (default) | nice 0 / nice 10 | 2,373 / 2,370 (−29 %) | 8.5 / 8.4 ms |
| **128 (compose file)** | none | 3,259 | 6.0 ms |
| **128 (compose file)** | nice 0 / nice 10 | 3,108 / 3,186 (−5 % / **−2 %**) | 6.4 / 6.3 ms |

Finding: each container is a separate cgroup and the kernel first divides CPU time between
cgroups by weight, so `nice` alone changes nothing between the agent and the AI app. The
compose file therefore gives the agent `cpu_shares: 128`. `scan_nice` still matters when the
agent runs directly on a host, and inside the agent it keeps the scan behind event handling.

## T-14: 24 h normal workload (NFR-07) — `t14/`

Started on 2026-12-09 at 17:32 with `bash simulations/run_t14.sh start 24`: legitimate ChromaDB
adds and queries every 2 s, run detached inside `ai-app`. `run_t14.sh report` summarises the
results so far at any time; see `t14/summary.md` for the latest report.

A first attempt was restarted after a few minutes: a documentation edit to the lab config
file (`config/agent.docker.yaml`, bind-mounted into the agent) was correctly reported as
CRITICAL (SR-07), but would have been counted as a false alarm of the workload.
