# T-14 normal workload (still running)

| | |
|---|---|
| started | 2026-12-09 17:32 |
| measured | 0.04 h of the planned 24 h |
| legitimate ChromaDB writes | 14 (plus about twice as many queries) |
| logged as INFO (whitelisted writer) | 14 |
| periodic full scans | 0 |
| heartbeats | 2 |
| **false alarms (MEDIUM or above)** | **0** (0.00 % of the writes; target <= 1 %, NFR-07) |
