# Lab results (week 9): full run and long-running tests

Same lab, data set and host as [week 7](../week7/README.md) and [week 8](../week8/README.md)
(watchdog and first-stage records enabled). The baseline was renewed before each part.

## 30-repetition run

`bash simulations/run_experiment.sh 30 results/week9/experiment` – files in
[`experiment/`](experiment/).

| Scenario | N | Detected | Severity | p50 ms | p95 ms | First record p95 ms |
|---|---|---|---|---|---|---|
| T-01 one byte, GPT-2 548 MB | 30 | 30 | CRITICAL | 805 | 817 | 3 |
| T-01 one byte, synthetic 100 MB | 30 | 29* | CRITICAL | 561 | 566 | 1 |
| T-01 one byte, synthetic 1 GB | 30 | 30 | CRITICAL | 1083 | 1107 | 1 |
| T-02 poisoned row | 30 | 30 | HIGH | 521 | 525 | 1 |
| T-03 `sqlite3` insert | 30 | 30 | HIGH | 508 | 510 | 0 |
| T-04 legitimate API write | 30 | 0 alerts | INFO | – | – | 0 |
| T-05 atomic replace | 30 | 30 | CRITICAL | 767 | 815 | 0 |
| T-06 delete | 30 | 30 | HIGH | 498 | 501 | 0 |
| T-07 `chmod` | 30 | 30 | CRITICAL** | 805 | 836 | 1 |
| T-08 mtime restored | 30 | 30 | HIGH | 522 | 525 | 0 |
| New file | 30 | 30 | MEDIUM | 502 | 504 | 1 |

**299 / 300 attacks detected, 0 false alarms on 30 legitimate ChromaDB writes; first-stage
record for all 330 writes, p95 1 ms.**

\* The one miss was not a real modification: `attacks.sh t01` overwrote a random byte with a
random value and in that repetition wrote the value that was already there. The kernel reported
the write (a `change_observed` record at 0 ms) but the hash did not change, so the agent
correctly raised no alert. `t01` now always writes a different value (checked on 200 runs).

\** T-07 ran on a file whose content T-01/T-05 had already changed; see week 7.

## Long-running tests

`bash simulations/run_long.sh results/week9/long 1000 20` – files in [`long/`](long/).

| Test | What was done | Result | Target |
|---|---|---|---|
| T-09 mmap | One byte changed through `mmap` in the GPT-2 model, the 100 MB file and `imdb_test.jsonl` | No kernel event (no first-stage record), as expected; all **3 / 3** found by the next periodic scan after **192 s** | ≤ 5 min, 100 % after the scan (NFR-06) |
| T-13 event storm | 1,000 new files written at the same time | **1,000 / 1,000** detected, the last one 1.05 s after the storm; no queue overflow | no loss (NFR-05) |
| T-14 normal workload | 20 min of legitimate ChromaDB traffic: 195 adds, 396 queries, periodic scans in between | **0 false alarms** (0 / 195 writes); every write INFO by `chroma` | ≤ 1 % (NFR-07) |

Agent after the storm and the workload: 33 MB memory (peak 54 MB), 0.05 % CPU; watchdog 6 MB.
The alert log (3,632 lines) still verifies.

## Not covered

* T-14 ran for 20 minutes, not 24 hours.
* Only the small data set was used (no TinyLlama, no 4 GB file).
