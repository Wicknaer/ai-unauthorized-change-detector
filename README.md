# AI Unauthorized Change Detector

[![ci](https://github.com/Wicknaer/ai-unauthorized-change-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/Wicknaer/ai-unauthorized-change-detector/actions/workflows/ci.yml)

**Unauthorized change detection for AI file systems** — a background agent (`fimagent`) that
watches model weights, vector databases and training datasets, detects unauthorized changes in
under a second and logs them as high-priority, tamper-evident alerts.

It addresses **OWASP Top 10 for LLM Applications 2026 – LLM05: Data and Model Poisoning** at the
file-system level: an attacker who gets write access to the files an LLM / RAG application
depends on can backdoor the model, poison the training data or inject misleading documents into
the vector store. The agent does not block writes; it makes sure none of them go unnoticed.

> Computer Engineering Design project — Fırat University, Department of Computer Engineering.
> Team **Makine Dairesi** (project no. 30).

## What it monitors

| Asset | Example files | Alert on change |
|---|---|---|
| Model weights | `.safetensors`, `.gguf`, `.pt`, `.bin` | CRITICAL |
| Agent config and baseline | `config.yaml`, `baseline.json` | CRITICAL |
| Vector database (ChromaDB) | `chroma.sqlite3`, HNSW index files | HIGH |
| Training / fine-tuning data | `.csv`, `.jsonl`, `.parquet` | HIGH |

Permission/ownership changes and new files are MEDIUM. Changes during maintenance mode and
changes by whitelisted processes (identified with fanotify) are logged as INFO.

## How it works

```mermaid
flowchart LR
    subgraph ai-data volume
      M[models] --- D[datasets] --- C[chroma]
    end
    APP[ai-app<br/>ChromaDB] -- legitimate writes --> C
    ATK[attacker] -- poisoning --> M & D & C
    subgraph agent container
      W[watcher<br/>inotify / fsnotify] --> DEB[debounce 500 ms]
      T[periodic full scan<br/>every 5 min] --> S
      DEB --> S[scanner<br/>chunked SHA-256]
      S --> DEC[decision<br/>baseline · maintenance · whitelist]
      DEC --> L[logger<br/>hash-chained JSON Lines]
      B[(signed baseline<br/>HMAC-SHA256)] --> S
    end
    M & D & C -. read-only .-> W
```

1. A kernel event arrives for a monitored path; bursts on the same file are coalesced (500 ms).
2. When the file settles it is rehashed in 4 MB chunks and compared with the **HMAC-signed baseline**.
   Decisions rely on the hash only, so a faked mtime (`touch -r`) does not hide a change.
3. The decision engine assigns a severity from the asset type, maintenance mode and whitelist.
4. The result is written as one JSON line that carries the hash of the previous line, so a
   deleted or edited log line is detectable.
5. A **periodic full scan** feeds the same decision step and catches what kernel events miss
   (mmap writes, queue overflow, changes made while the agent was down).

The agent also protects itself: a forged baseline is rejected (CRITICAL), its own config file
is monitored, and a gap in heartbeats is reported on restart.

## Quick start (any OS, no Docker)

Requires Go 1.22+ and Python 3.

```bash
bash examples/demo/run_demo.sh
```

The demo builds the agent, creates small sample assets, takes a signed baseline, runs the
attack simulations and shows the detections:

```text
== Full scan after the attacks (exit code 1 = alerts found)
[HIGH]     detection deleted   .../datasets/imdb_train.csv        - monitored file deleted
[HIGH]     detection modified  .../datasets/imdb_train.jsonl      - content differs from baseline
[CRITICAL] detection modified  .../models/gpt2-demo.safetensors   - content differs from baseline
[CRITICAL] detection modified  .../models/tinyllama-demo.gguf     - content differs from baseline
scan complete: 6 files, 8.4 MiB, 5 change(s), 5 alert(s), 7ms

== T-11: forge the baseline (signature check must fail)
[CRITICAL] integrity baseline_signature_invalid .../state/baseline.json
fimagent: invalid baseline signature

== T-15: delete a line from the alert log (chain must break)
log chain BROKEN after 2 valid line(s): line 3: prev_hash does not match the previous line
```

For real-time detection, start the agent and change a file in another terminal:

```bash
examples/demo/bin/fimagent watch -config examples/demo/config.yaml
```

## Docker lab

The isolated test environment from the project plan: four containers on an internal network
with no internet access.

```bash
docker compose -f docker/docker-compose.yml up -d --build      # first run downloads ~6 GB of test data
docker compose -f docker/docker-compose.yml exec attacker bash /simulations/attacks.sh t01
docker compose -f docker/docker-compose.yml logs --tail 5 agent
```

| Service | Role |
|---|---|
| `data-init` | One-shot loader: GPT-2, TinyLlama GGUF, synthetic 100 MB–4 GB files, IMDB, SQuAD → ChromaDB |
| `ai-app` | ChromaDB server, the legitimate writer |
| `agent` | `fimagent`; `/data` mounted **read-only**, private `agent-state` volume, `cap_drop: ALL` + `SYS_ADMIN` |
| `watchdog` | External heartbeat check of the agent (read-only access to its state) |
| `log-collector` | Remote syslog receiver: keeps a copy of every record where neither the attacker nor the agent can change it |
| `attacker` | Compromised process with write access to `/data` |

### Live demo

With the lab running, one script walks through the main scenarios (legitimate write, model and
data poisoning, direct database write, hidden mtime, maintenance mode, attacks on the agent,
reporting) and shows what the agent logged after each step:

```bash
bash simulations/live_demo.sh          # press Enter before each step; -y runs all of them
```

See [docs/installation.md](docs/installation.md) for details and
[docs/isolation_check.sh](docs/isolation_check.sh) for the isolation checks.

## CLI

```text
fimagent init          create the HMAC key and the first signed baseline
fimagent watch         run the agent (real-time events + periodic full scan)
fimagent scan          one-shot full scan against the baseline (exit code 1 if alerts)
fimagent maintenance   on|off|status - suppress alerts during authorized updates; "off" renews the baseline
fimagent rebaseline    renew the signed baseline (-reason required)
fimagent report        list or export records (-since 24h -min HIGH -format table|csv|json -out file)
fimagent verify-log    verify the hash chain of the alert log
fimagent status        show baseline, maintenance and heartbeat state
fimagent watchdog      external heartbeat check, run apart from the agent
fimagent collect       remote syslog receiver that keeps a copy of every record
```

Every command forwards its records over syslog when `FIM_SYSLOG_ADDR` is set
(`tcp://host:port`); Slack/Discord alerts use `FIM_WEBHOOK_URL`.

Authorized model update (UC-03):

```bash
fimagent maintenance on  -by ml-engineer -reason "fine-tuned v2"
cp new-model.safetensors /data/models/            # no alerts while maintenance is on
fimagent maintenance off -by ml-engineer          # baseline renewed and logged
```

## Configuration

```yaml
agent:
  state_dir: /var/lib/fimagent   # baseline, HMAC key, maintenance flag
  scan_interval: 5m
  debounce: 500ms
  scan_nice: 10                  # full scans run at low CPU and I/O priority
watch:
  - name: models
    path: /data/models
    asset: model                 # model | config | vectordb | dataset
    patterns: ["*.safetensors", "*.gguf"]
exclude: ["*-journal", "*-wal", "*-shm"]   # SQLite temp files written by ChromaDB
```

Full example: [config/agent.docker.yaml](config/agent.docker.yaml). Unknown keys, nested
watch roots, a state directory inside a monitored directory and similar mistakes are rejected
at start-up.

## Repository layout

| Path | Contents |
|---|---|
| `agent/` | Go source of the agent: `config`, `hasher`, `baseline`, `scanner`, `watcher`, `attribution`, `decision`, `logger`, `state`, `report`, `notify`, `watchdog`, `agent` packages and `cmd/fimagent` |
| `simulations/` | Attack scripts (T-01 … T-15), the live demo, experiment and long-run scripts, `measure.py` |
| `results/` | Raw data and summaries of the lab runs, week by week (`final/` for the last week) |
| `docker/` | Compose file and Dockerfiles for the lab |
| `data/` | Scripts that download and prepare the test data |
| `config/` | Agent configuration for the lab |
| `examples/demo/` | Self-contained local demo |
| `docs/` | Installation, log schema, baseline format, exclusions, requirements status |

## Results

All numbers come from the Docker lab (small data set: GPT-2, 100 MB and 1 GB synthetic files,
IMDB, 2,000 SQuAD paragraphs in ChromaDB). Details and raw data are in `results/`.

| What was measured | Result | Target |
|---|---|---|
| Attacks detected in real time, 30 repetitions × 10 scenarios | **299 / 300** (the miss was a test write that did not change the file) | ≥ 95 % (NFR-06) |
| Detection time incl. SHA-256, files < 100 MB | p95 **≤ 0.57 s** | ≤ 1 s (NFR-02) |
| First "change observed" record | p95 **1 ms** | ≤ 200 ms (NFR-01) |
| False alarms on legitimate ChromaDB writes | **0** (20 min, 195 writes; a 24 h run was started in the final week) | ≤ 1 % (NFR-07) |
| mmap writes (no kernel event) | 3 / 3 found by the periodic scan after 192 s | ≤ 5 min (T-09) |
| Event storm, 1,000 files at once | 1,000 / 1,000, nothing lost | NFR-05 |
| 10,000 extra files (7.1 GiB in total) | all detected in real time; full scan 4.3 s; peak memory 75 MB | NFR-04 |
| Agent stopped by the attacker | watchdog CRITICAL after 109–127 s; change found at restart | ≤ 2 heartbeats (SR-05) |
| Forged baseline / edited log line | CRITICAL within 2 s / chain broken at that exact line | SR-01, SR-06 |
| Workload slowdown during full scans | 2 % with the agent's low CPU weight (29 % without) | ≤ 5 % (NFR-09) |
| Memory / CPU when idle | 34 MB, 0.03 % | ≤ 150 MB, ≤ 2 % (NFR-08) |

Not covered: quarantine/restore (FR-19, optional), the 4 GB file and the 50 GB total (the lab
used the small data set), and the full 24 h of T-14 at the time of the final presentation.

Requirement-by-requirement status: [docs/requirements_status.md](docs/requirements_status.md).

## Team

| Name | Role |
|---|---|
| Bahadır Şahin | Project lead, security architecture, development |
| Hüseyin Emre Bülbül | AI infrastructure, documentation, development |
| Barış Özküçük | Systems engineering, virtualization, development |

## References

1. OWASP GenAI Security Project (2026). *OWASP Top 10 for LLM Applications 2026 — LLM05: Data and Model Poisoning.*
2. Linux man-pages project. *inotify(7)*, *fanotify(7)*.
3. Maas, A. L. et al. (2011). *Learning Word Vectors for Sentiment Analysis* (IMDB dataset).
4. Rajpurkar, P. et al. (2016). *SQuAD: 100,000+ Questions for Machine Comprehension of Text.*
