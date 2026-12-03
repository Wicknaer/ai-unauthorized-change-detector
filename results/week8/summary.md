| Scenario | N | TP | FN | FP | Severity | p50 ms | p95 ms | max ms | first record p95 ms |
|---|---|---|---|---|---|---|---|---|---|
| newfile | 10 | 10 | 0 | 0 | MEDIUM | 503 | 504 | 504 | 2 |
| t01:gpt2-124m.safetensors | 10 | 10 | 0 | 0 | CRITICAL | 807 | 810 | 811 | 1 |
| t01:synthetic_100m.bin | 10 | 10 | 0 | 0 | CRITICAL | 560 | 564 | 564 | 1 |
| t01:synthetic_1g.bin | 10 | 10 | 0 | 0 | CRITICAL | 1102 | 1147 | 1147 | 1 |
| t02 | 10 | 10 | 0 | 0 | HIGH | 521 | 527 | 529 | 1 |
| t03 | 10 | 10 | 0 | 0 | HIGH | 509 | 510 | 510 | 0 |
| t04 | 10 | 0 | 0 | 0 | INFO | - | - | - | 1 |
| t05 | 10 | 10 | 0 | 0 | CRITICAL | 766 | 780 | 787 | 0 |
| t06 | 10 | 10 | 0 | 0 | HIGH | 499 | 500 | 500 | 1 |
| t07 | 10 | 10 | 0 | 0 | CRITICAL | 809 | 850 | 871 | 3 |
| t08 | 10 | 10 | 0 | 0 | HIGH | 526 | 528 | 528 | 0 |

- Attacks: 100, detected (TP): 100, missed (FN): 0 -> real-time detection rate 100.0 %
- Legitimate writes: 10, false alarms on them: 0
- Unexplained alerts during the experiment: 0
- Latency over all detections: p50 544 ms, p95 1101 ms
- First-stage record (NFR-01): 110 of 110 writes, p50 0 ms, p95 1 ms
