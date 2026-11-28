#!/usr/bin/env python3
"""Summarize a gateway-acp traffic log: which methods flow in which direction, and how often.

    python gateway/acp_log_summary.py [LOG]        # default: newest ~/.cache/mpg/logs/acp-*.jsonl

Answers the step 1 questions: does the agent call fs/read_text_file? terminal/*? Which
session/update kinds show up?
"""

import json
import sys
from collections import Counter
from pathlib import Path


def main() -> int:
    if len(sys.argv) > 1:
        path = Path(sys.argv[1])
    else:
        logs = sorted((Path.home() / ".cache/mpg/logs").glob("acp-*.jsonl"), key=lambda p: p.stat().st_mtime)
        if not logs:
            print("no logs found", file=sys.stderr)
            return 1
        path = logs[-1]

    methods, updates, notes, raw = Counter(), Counter(), [], 0
    pending = {}  # (dir, id) -> method, to label responses
    for line in path.open(encoding="utf-8", errors="replace"):
        e = json.loads(line)
        d = e["dir"]
        if d == "PROXY":
            notes.append(e["note"])
            continue
        if e.get("forwarded"):  # rewritten copy of a message already counted
            continue
        if "raw" in e:
            raw += 1
            continue
        msg = e["msg"]
        if e.get("method"):
            methods[(d, e["method"])] += 1
            if e.get("id") is not None:
                pending[(d, e["id"])] = e["method"]
            if e["method"] == "session/update":
                updates[msg.get("params", {}).get("update", {}).get("sessionUpdate", "?")] += 1
        else:  # response: it travels opposite to its request
            other = "AIR→AGENT" if d in ("AGENT→AIR", "PROXY→AIR") else "AGENT→AIR"
            req = pending.get((other, e.get("id")), "?")
            kind = "error" if "error" in msg else "result"
            methods[(d, f"  ↳ {kind} of {req}")] += 1

    print(f"log: {path}\n")
    for (d, m), n in sorted(methods.items()):
        print(f"{d:10} {n:5}  {m}")
    if updates:
        print("\nsession/update kinds:")
        for k, n in updates.most_common():
            print(f"  {n:5}  {k}")
    if raw:
        print(f"\n!! {raw} non-JSON line(s) on the wire")
    if notes:
        print("\nproxy notes:")
        for n in notes:
            print(f"  {n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
