"""Summarise a T-14 run (simulations/run_t14.sh): false alarms under the normal workload.

    python simulations/t14_report.py OUT_DIR [STATE]

OUT_DIR holds window.txt (start in unix ms, planned hours), truth.txt (one "@@ t04 <ms> <path>"
line per legitimate write) and alerts.jsonl (a copy of the agent log, replaced by
alerts_window.jsonl: the non-INFO and summary records of the window). Prints a Markdown summary.
"""
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


def ts_ms(s):
    s = s.replace("Z", "+00:00")
    if "." in s:
        head, rest = s.split(".", 1)
        s = head + "." + rest[:-6][:6].ljust(6, "0") + rest[-6:]
    return datetime.fromisoformat(s).timestamp() * 1000


def main():
    out = Path(sys.argv[1])
    state = sys.argv[2] if len(sys.argv) > 2 else ""
    win = out.joinpath("window.txt").read_text().split()
    start, hours = int(win[0]), float(win[1]) if len(win) > 1 else 24
    writes = [int(l.split()[2]) for l in out.joinpath("truth.txt").read_text().splitlines() if l.startswith("@@ ")]
    end = max(writes[-1] + 5000 if writes else start, start)
    if state.startswith("still"):
        end = time.time() * 1000

    info = alarms = scans = heartbeats = 0
    alarm_lines = []
    kept = []  # records worth keeping in the repository: everything except INFO noise
    full = out.joinpath("alerts.jsonl")
    for line in full.read_text(encoding="utf8", errors="replace").splitlines():
        if not line.startswith("{"):
            continue
        r = json.loads(line)
        t = ts_ms(r["ts"])
        if not start <= t <= end:
            continue
        typ, sev = r["type"], r.get("severity", "INFO")
        if sev != "INFO" or typ in ("summary", "baseline", "maintenance"):
            kept.append(line)
        if typ == "summary" and r.get("event") == "scan_complete":
            scans += 1
        elif typ == "heartbeat":
            heartbeats += 1
        elif typ == "detection" and sev == "INFO":
            info += 1
        elif typ in ("detection", "integrity") and sev != "INFO":
            alarms += 1
            alarm_lines.append(f"| {r['ts'][:19]} | {sev} | {typ} {r.get('event', '')} | {r.get('path', '')} |")

    # The full agent log is tens of MB; keep only the window's non-INFO and summary records.
    out.joinpath("alerts_window.jsonl").write_text("".join(k + "\n" for k in kept), encoding="utf8")
    full.unlink()

    dur_h = (end - start) / 3_600_000
    rate = 100 * alarms / len(writes) if writes else 0
    started = datetime.fromtimestamp(start / 1000, timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M")
    print(f"# T-14 normal workload ({state})\n")
    print(f"| | |\n|---|---|")
    print(f"| started | {started} |")
    print(f"| measured | {dur_h:.2f} h of the planned {hours:g} h |")
    print(f"| legitimate ChromaDB writes | {len(writes)} (plus about twice as many queries) |")
    print(f"| logged as INFO (whitelisted writer) | {info} |")
    print(f"| periodic full scans | {scans} |")
    print(f"| heartbeats | {heartbeats} |")
    print(f"| **false alarms (MEDIUM or above)** | **{alarms}** ({rate:.2f} % of the writes; target <= 1 %, NFR-07) |")
    if alarm_lines:
        print("\n| time (UTC) | severity | record | path |\n|---|---|---|---|")
        print("\n".join(alarm_lines[:50]))


if __name__ == "__main__":
    main()
