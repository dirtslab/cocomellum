#!/usr/bin/env python3
"""Summarize a gateway-acp traffic log: which methods flow in which direction, and how often.

    python gateway/acp_log_summary.py [LOG]   # default: newest acp-<time>-<pid>.jsonl in $MPG_LOGS,
                                              # else $MPG_CACHE/logs (default ~/.cache/mpg/logs)

Answers the step 1 questions: does the agent call fs/read_text_file? terminal/*? Which
session/update kinds show up? The live gateway's logs (acp-live-*.jsonl, same dir) are not picked by default.
"""

import json
import sys
from collections import Counter
from pathlib import Path

from acp_proxy import log_dir


def newest_log():
    # gateway-acp names its logs acp-<YYYYmmdd>-...; the digit keeps out the live gateway's acp-live-*
    logs = sorted(log_dir().glob("acp-[0-9]*.jsonl"), key=lambda p: p.stat().st_mtime)
    return logs[-1] if logs else None


def main() -> int:
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else newest_log()
    if path is None:
        print(f"no gateway-acp logs in {log_dir()}", file=sys.stderr)
        return 1

    methods, updates, notes, raw, broken = Counter(), Counter(), [], 0, 0
    pending = {}  # (dir, id) -> method, to label responses
    for line in path.open(encoding="utf-8", errors="replace"):
        try:
            e = json.loads(line)
        except ValueError:  # e.g. a last line cut off by a crash
            broken += 1
            continue
        if not isinstance(e, dict):
            broken += 1
            continue
        d = e.get("dir", "?")
        if d == "PROXY":
            notes.append(e.get("note", ""))
            continue
        if e.get("forwarded"):  # rewritten copy of a message already counted
            continue
        msg = e.get("msg")
        if not isinstance(msg, dict):  # not JSON ("raw"), or JSON that is not an object
            raw += 1
            continue
        method, mid = msg.get("method"), msg.get("id")
        if isinstance(method, str):
            methods[(d, method)] += 1
            if mid is not None:
                pending[(d, json.dumps(mid))] = method
            params = msg.get("params")
            if method == "session/update":
                upd = params.get("update") if isinstance(params, dict) else None
                updates[upd.get("sessionUpdate", "?") if isinstance(upd, dict) else "?"] += 1
        else:  # response: it travels opposite to its request
            other = "AIR→AGENT" if d in ("AGENT→AIR", "PROXY→AIR") else "AGENT→AIR"
            req = pending.get((other, json.dumps(mid)), "?")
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
        print(f"\n!! {raw} line(s) on the wire that are not a JSON object")
    if broken:
        print(f"\n!! {broken} unreadable log line(s)")
    if notes:
        print("\nproxy notes:")
        for n in notes:
            print(f"  {n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
