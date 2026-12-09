#!/usr/bin/env bash
# Scan priority test (NFR-09): does a full scan slow down the AI workload?
#
#   bash simulations/run_priority.sh [OUT_DIR]
#
# A stand-in for model inference runs in the ai-app container: fixed-size CPU steps (~20 ms)
# for 20 s, and every step's duration is recorded. It runs three times: alone, next to a full
# scan at normal priority (scan_nice 0) and next to a full scan at the default scan_nice 10.
# Both are pinned to the same CPU core with taskset, so they really compete; on an idle
# many-core machine they would not.
#
# Finding (final week): containers are separate cgroups and the kernel first splits CPU time
# between cgroups by their weight, so nice alone only orders threads inside the agent's own
# container. The compose file therefore also gives the agent a low CPU weight (cpu_shares 128
# against the default 1024). scan_nice still applies when the agent runs on a host directly.
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
OUT="${1:-results/priority-$(date +%Y%m%d-%H%M%S)}"
DC="docker compose -f docker/docker-compose.yml"
mkdir -p "$OUT"
REPORT="$OUT/priority.txt"
: > "$REPORT"
say() { echo "$*" | tee -a "$REPORT"; }

# Configs that differ only in scan_nice.
for n in 0 10; do
  $DC exec -T agent sh -c "sed 's/^agent:$/agent:\n  scan_nice: $n/' /etc/fimagent/config.yaml > /tmp/nice$n.yaml"
done

workload() { # workload <label>: prints p50/p95/max step time in ms
  $DC exec -T ai-app taskset -c 0 python - "$1" <<'PY'
import hashlib, sys, time
buf = b"x" * (1 << 20)
steps = []
end = time.time() + 20
while time.time() < end:
    t = time.perf_counter()
    for _ in range(12):
        hashlib.sha256(buf).digest()
    steps.append((time.perf_counter() - t) * 1000)
steps.sort()
q = lambda p: steps[min(len(steps) - 1, int(p * len(steps)))]
print(f"{sys.argv[1]:<28} steps {len(steps):5d}  p50 {q(0.5):6.1f} ms  p95 {q(0.95):6.1f} ms  max {steps[-1]:6.1f} ms")
PY
}

scan_loop() { # scan_loop <nice>: full scans back to back on core 0 for ~20 s
  $DC exec -T agent sh -c "end=\$((\$(date +%s) + 20)); while [ \$(date +%s) -lt \$end ]; do taskset -c 0 fimagent scan -config /tmp/nice$1.yaml >/dev/null; done" &
}

say "scan priority test $(date -u +%Y-%m-%dT%H:%M:%SZ), workload and scan on CPU core 0"
say "agent container CPU weight: $(docker inspect -f '{{.HostConfig.CpuShares}}' fim-lab-agent-1) (0 = default 1024)"
workload "workload alone" | tee -a "$REPORT"
scan_loop 0; sleep 1
workload "with scan, scan_nice 0" | tee -a "$REPORT"
wait
scan_loop 10; sleep 1
workload "with scan, scan_nice 10" | tee -a "$REPORT"
wait
