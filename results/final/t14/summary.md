# T-14 normal workload (still running)

| | |
|---|---|
| started | 2026-12-09 17:32 |
| measured | 0.02 h of the planned 24 h |
| legitimate ChromaDB writes | 7 (plus about twice as many queries) |
| logged as INFO (whitelisted writer) | 7 |
| periodic full scans | 0 |
| heartbeats | 1 |
| **false alarms (MEDIUM or above)** | **0** (0.00 % of the writes; target <= 1 %, NFR-07) |
