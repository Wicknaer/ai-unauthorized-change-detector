| Scenario | N | TP | FN | FP | Severity | p50 ms | p95 ms | max ms | first record p95 ms |
|---|---|---|---|---|---|---|---|---|---|
| t04 | 195 | 0 | 0 | 0 | INFO | - | - | - | 0 |
| t09 | 3 | 3 | 0 | 0 | CRITICAL, HIGH | 192055 | 192486 | 192533 | - |

- Attacks: 3, detected (TP): 3, missed (FN): 0 -> real-time detection rate 100.0 %
- Legitimate writes: 195, false alarms on them: 0
- Unexplained alerts during the experiment: 0
- Latency over all detections: p50 192055 ms, p95 192486 ms
- Event storm (T-13): 1000 files under /data/datasets/storm_1796230048378 detected, the last one 1047.0 ms after the storm ended
- First-stage record (NFR-01): 195 of 198 writes, p50 0 ms, p95 0 ms
