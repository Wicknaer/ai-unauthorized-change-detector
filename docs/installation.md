# Installation

## Requirements

| Component | Requirement |
|---|---|
| OS | Linux, kernel 5.1 or newer (Ubuntu 22.04 / 24.04 LTS recommended) |
| Containers | Docker Engine + Docker Compose v2 |
| Hardware | 4 cores, 8 GB RAM, 60 GB free disk (the 4 GB synthetic file and the models need room) |
| Development | Go 1.22+, Python 3.10+ |

> The lab keeps all monitored data in Docker **named volumes**, which live inside Docker's own
> Linux VM, so it also runs on Docker Desktop for Windows/macOS (the final tests ran on Windows 11
> with Docker Desktop and the WSL2 back end). What does not work is monitoring a Windows folder
> bind-mounted into a container: Docker Desktop does not deliver its file events.

## 1. Lab (Docker)

```bash
git clone https://github.com/Wicknaer/ai-unauthorized-change-detector.git
cd ai-unauthorized-change-detector
docker compose -f docker/docker-compose.yml up -d --build
```

The first start takes a while: `data-init` downloads GPT-2 and TinyLlama, generates the
synthetic files, converts IMDB and builds the SQuAD ChromaDB collection. Later starts skip
all downloads (`/data/.init-complete`). For a quick smoke test use smaller inputs:

```bash
MODELS=gpt2 SYNTHETIC_SIZES=100M SQUAD_LIMIT=2000 docker compose -f docker/docker-compose.yml up -d --build
```

Check that everything is up and the agent created its baseline:

```bash
docker compose -f docker/docker-compose.yml ps
docker compose -f docker/docker-compose.yml logs agent
docker compose -f docker/docker-compose.yml exec agent fimagent status
```

Verify the network and volume isolation:

```bash
bash docs/isolation_check.sh
```

Run an attack from the compromised container and watch the alert appear:

```bash
docker compose -f docker/docker-compose.yml exec attacker bash /simulations/attacks.sh t01
docker compose -f docker/docker-compose.yml logs --tail 5 agent
docker compose -f docker/docker-compose.yml exec agent fimagent report -since 10m
```

### Live demo

`simulations/live_demo.sh` walks through the main scenarios step by step (press Enter before
each step; `-y` runs them all, `-y 3 5` only steps 3 and 5). Run it from Git Bash on Windows.

```bash
bash simulations/live_demo.sh
```

### Remote copy of the log (FR-15, SR-06)

The agent and the watchdog forward every record over syslog (RFC 5424, TCP) to the
`log-collector` service, which stores them in its own volume. Set `FIM_SYSLOG_ADDR`
(`tcp://host:port` or `udp://host:port`) to send them to a real syslog server instead, and
`FIM_SYSLOG_MIN` to forward only alerts (for example `HIGH`).

```bash
docker compose -f docker/docker-compose.yml exec log-collector tail -n 3 /var/log/fimremote/remote.jsonl
```

### Long-running and scale tests

```bash
bash simulations/run_t14.sh start 24     # T-14: 24 h of legitimate ChromaDB traffic (runs detached)
bash simulations/run_t14.sh report       # results so far; "stop" ends it and writes the report
bash simulations/run_scale.sh            # NFR-04: 10,000 extra files
bash simulations/run_priority.sh         # NFR-09: workload slowdown during a full scan
```

### Known issues

* **Embedding model download fails in `ai-app`:** the lab network is `internal`, so the image
  pre-downloads `all-MiniLM-L6-v2` at build time. Rebuild the image if you change Chroma versions.
* **ChromaDB cannot write `/data/chroma`:** `data-init` runs as root; it hands `/data/chroma`
  over to UID 1000 at the end (`CHROMA_UID`). If you created the volume by hand, run
  `chown -R 1000:1000` on it.

## 2. Agent only (no Docker)

```bash
cd agent
go build -o fimagent ./cmd/fimagent
./fimagent init  -config /path/to/config.yaml
./fimagent watch -config /path/to/config.yaml
```

See `config/agent.docker.yaml` for a commented configuration and `examples/demo/` for a
self-contained demo that runs on any OS.

## 3. Development

```bash
cd agent
go vet ./...
go test ./...
go test -bench . ./internal/hasher/
```
