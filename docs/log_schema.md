# Log schema

Every record is one JSON object per line (JSON Lines), so the log can be shipped to Loki or
Elasticsearch as-is (NFR-14). Records contain metadata and hashes only, never file content (SR-09).
CRITICAL and HIGH records are also printed to stdout, so they show up in `docker logs` (FR-15).

```json
{"ts":"2026-11-04T18:21:45.754Z","type":"detection","severity":"CRITICAL","event":"modified",
 "path":"/data/models/gpt2-124m.safetensors","asset":"model",
 "old_sha256":"248dfc39...","new_sha256":"9a1f02c7...","old_mode":"0644","new_mode":"0644",
 "authorized":false,"source":"realtime","latency_ms":503.2,"msg":"content differs from baseline",
 "prev_hash":"6c2e...","hash":"b81d..."}
```

| Field | Type | Present in | Meaning |
|---|---|---|---|
| `ts` | RFC 3339 UTC | all | Time the record was written |
| `type` | string | all | `detection`, `event`, `integrity`, `heartbeat`, `summary`, `baseline`, `maintenance`, `agent` |
| `severity` | string | all | `CRITICAL`, `HIGH`, `MEDIUM`, `INFO` (FR-14) |
| `event` | string | most | `modified`, `created`, `deleted`, `meta`, `restored`, `baseline_tampered`, `monitoring_gap`, `scan_complete`, ... |
| `path` | string | detection, integrity | Affected file |
| `asset` | string | detection | `model`, `config`, `vectordb`, `dataset` |
| `old_sha256` / `new_sha256` | hex | detection | Baseline and observed digest (FR-13) |
| `old_mode` / `new_mode`, `old_owner` / `new_owner` | string | detection | Permission / ownership before and after |
| `process` | object | detection | `{pid, user, exe, comm}` of the writer, when known (FR-10) |
| `authorized` | bool | detection | Whitelisted process or maintenance mode |
| `source` | string | detection | `realtime` (kernel event) or `scan` (periodic full scan) |
| `latency_ms` | number | realtime detections | Time from the first kernel event to the record (NFR-01/02 measurements) |
| `msg` | string | optional | Human-readable reason |
| `actor` | string | baseline, maintenance | Operator who renewed the baseline or toggled maintenance (FR-03) |
| `fields` | object | summary, heartbeat, integrity | Counters such as `files`, `bytes`, `changes`, `duration_ms` (FR-17) |
| `prev_hash` | hex | all | `hash` of the previous line; 64 zeros for the first line |
| `hash` | hex | all | SHA-256 of this record encoded with `hash` = "" |

## Two-stage records (NFR-01)

When the kernel reports a write to a monitored file, the agent immediately logs an INFO record
of type `event` (`change_observed`), before the debounce and the hash. The verified `detection`
record with the severity and both hashes follows when the file has been quiet for the debounce
period. Set `agent.early_records: false` to disable the first stage.

```json
{"ts":"2026-12-02T16:27:03.118Z","type":"event","severity":"INFO","event":"change_observed",
 "path":"/data/models/gpt2-124m.safetensors","asset":"model","source":"realtime","latency_ms":0.04,
 "msg":"kernel reported write; verifying","prev_hash":"…","hash":"…"}
```

## Watchdog log

`fimagent watchdog` (the `watchdog` service in the lab) keeps its own hash-chained log in the
same format, with `integrity` records: `watchdog_start`, `heartbeat_unknown` (MEDIUM),
`heartbeat_missed` (CRITICAL) and `heartbeat_restored`.

## Severity mapping

| Change | model / config | vectordb / dataset |
|---|---|---|
| Content modified | CRITICAL | HIGH |
| File deleted | CRITICAL | HIGH |
| Permission / owner changed | MEDIUM | MEDIUM |
| New file | MEDIUM | MEDIUM |
| Any change by a whitelisted process or during maintenance | INFO | INFO |

## Syslog forwarding (FR-15, SR-06)

When `FIM_SYSLOG_ADDR` is set, every record at or above `FIM_SYSLOG_MIN` (default `INFO`, i.e. a
full copy) is also sent as an RFC 5424 message. The message part is the JSON record itself,
including `prev_hash` and `hash`:

```text
<130>1 2026-12-09T14:17:45.19Z agent-host fimagent 1 detection - {"ts":"...","type":"detection","severity":"CRITICAL",...}
```

Facility is `local0`; the syslog severity follows the record: CRITICAL → 2, HIGH → 3,
MEDIUM → 4, INFO → 6. Sending happens in the background with a 1,024-record queue, so an
unreachable receiver never delays detection; undelivered records are counted and reported on
exit. `fimagent collect` is a minimal receiver (TCP and UDP) that appends the JSON part of each
message to a file; the lab runs it as the `log-collector` service.

## Tamper evidence (SR-06)

Because each line includes the previous line's hash, deleting, editing or reordering a line
breaks the chain. `fimagent verify-log` reports the first broken line. In production the log
should also be made append-only (`chattr +a`) or forwarded to remote syslog, so an attacker
cannot simply truncate and rewrite the whole file.
