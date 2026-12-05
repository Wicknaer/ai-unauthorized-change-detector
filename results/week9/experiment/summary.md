| Scenario | N | TP | FN | FP | Severity | p50 ms | p95 ms | max ms | first record p95 ms |
|---|---|---|---|---|---|---|---|---|---|
| newfile | 30 | 30 | 0 | 0 | MEDIUM | 502 | 504 | 1635 | 1 |
| t01:gpt2-124m.safetensors | 30 | 30 | 0 | 0 | CRITICAL | 805 | 817 | 818 | 3 |
| t01:synthetic_100m.bin | 30 | 29 | 1 | 0 | -, CRITICAL | 561 | 566 | 568 | 1 |
| t01:synthetic_1g.bin | 30 | 30 | 0 | 0 | CRITICAL | 1083 | 1107 | 1165 | 1 |
| t02 | 30 | 30 | 0 | 0 | HIGH | 521 | 525 | 530 | 1 |
| t03 | 30 | 30 | 0 | 0 | HIGH | 508 | 510 | 516 | 0 |
| t04 | 30 | 0 | 0 | 0 | INFO | - | - | - | 0 |
| t05 | 30 | 30 | 0 | 0 | CRITICAL | 767 | 815 | 887 | 0 |
| t06 | 30 | 30 | 0 | 0 | HIGH | 498 | 501 | 502 | 0 |
| t07 | 30 | 30 | 0 | 0 | CRITICAL | 805 | 836 | 859 | 1 |
| t08 | 30 | 30 | 0 | 0 | HIGH | 522 | 525 | 526 | 0 |

- Attacks: 300, detected (TP): 299, missed (FN): 1 -> real-time detection rate 99.7 %
- Legitimate writes: 30, false alarms on them: 0
- Unexplained alerts during the experiment: 0
- Latency over all detections: p50 558 ms, p95 1084 ms
- First-stage record (NFR-01): 330 of 330 writes, p50 0 ms, p95 1 ms
