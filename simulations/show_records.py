"""Pretty-print agent records for the live demo (simulations/live_demo.sh).

    docker compose ... exec -T agent tail -n 300 /var/lib/fimagent/alerts.jsonl | python simulations/show_records.py SINCE_MS [TYPES]

Prints the records written at or after SINCE_MS (unix milliseconds), one per line, coloured
by severity. TYPES is a comma-separated list of record types (default: detection,integrity,
maintenance,baseline). The first-stage "event" records are summarised as a count.
"""
import json
import sys
from datetime import datetime, timezone

COLORS = {"CRITICAL": "\033[1;31m", "HIGH": "\033[31m", "MEDIUM": "\033[33m", "INFO": "\033[32m"}
RESET = "\033[0m"


def parse_ts(s):
    # Go writes up to nanoseconds; Python parses microseconds.
    s = s.replace("Z", "+00:00")
    if "." in s:
        head, rest = s.split(".", 1)
        frac, tz = rest[:-6], rest[-6:]
        s = head + "." + frac[:6].ljust(6, "0") + tz
    return datetime.fromisoformat(s)


def main():
    since = int(sys.argv[1]) / 1000 if len(sys.argv) > 1 else 0
    types = set((sys.argv[2] if len(sys.argv) > 2 else "detection,integrity,maintenance,baseline").split(","))
    color = sys.stdout.isatty() or "--color" in sys.argv
    events = 0
    shown = 0
    for line in sys.stdin:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            r = json.loads(line)
        except ValueError:
            continue
        ts = parse_ts(r["ts"])
        if ts.timestamp() < since:
            continue
        if r["type"] == "event":
            events += 1
            if "event" not in types:
                continue
        elif r["type"] not in types:
            continue
        sev = r.get("severity", "INFO")
        tag = f"[{sev}]"
        if color:
            tag = COLORS.get(sev, "") + tag + RESET
        what = r["type"] + (" " + r["event"] if r.get("event") else "")
        parts = [ts.astimezone().strftime("%H:%M:%S.%f")[:-3], f"{tag:<10}", what]
        if r.get("path"):
            parts.append(r["path"])
        p = r.get("process")
        if p:
            parts.append(f"by {p.get('comm', '?')} (pid {p.get('pid', '?')}, user {p.get('user', '?')})")
        if r.get("latency_ms") is not None:
            parts.append(f"{r['latency_ms']:.0f} ms after the write")
        if r.get("msg"):
            parts.append("- " + r["msg"])
        print("   " + "  ".join(parts))
        shown += 1
    if events:
        print(f"   ({events} first-stage 'change observed' record(s) written right at the write)")
    if not shown:
        print("   (no matching record yet)")


if __name__ == "__main__":
    main()
