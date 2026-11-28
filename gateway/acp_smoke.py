#!/usr/bin/env python3
"""Drive an ACP agent (the gateway, or any agent) the way Air does, without the IDE.

    python3 gateway/acp_smoke.py --cwd REPO [--prompt TEXT] [--deny] -- CMD [ARGS...]

initialize → session/new (with a fake jetbrains_air_ide MCP server, like Air) → optional session/prompt.
Permission requests are answered allow_once (or reject_once with --deny). Prints the agent's message
text, tool calls and the stop reason; exits when the turn ends.
"""

import argparse
import json
import subprocess
import sys
import threading

FAKE_AIR_MCP = {"type": "stdio", "name": "jetbrains_air_ide", "command": "/bin/false", "args": [], "env": []}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cwd", required=True)
    ap.add_argument("--prompt")
    ap.add_argument("--deny", action="store_true", help="answer permission requests with reject_once")
    ap.add_argument("--timeout", type=float, default=180)
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    a = ap.parse_args()
    cmd = a.cmd[1:] if a.cmd[:1] == ["--"] else a.cmd

    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
    waiters, results = {}, {}

    def send(msg):
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()

    def request(id_, method, params):
        ev = waiters[id_] = threading.Event()
        send({"jsonrpc": "2.0", "id": id_, "method": method, "params": params})
        if not ev.wait(a.timeout):
            sys.exit(f"timeout waiting for {method}")
        r = results[id_]
        if "error" in r:
            print(f"<< {method} error: {r['error']}")
        return r.get("result")

    def reader():
        for line in proc.stdout:
            m = json.loads(line)
            if "id" in m and "method" not in m:  # response to us
                results[m["id"]] = m
                waiters.pop(m["id"]).set()
            elif m.get("method") == "session/request_permission":
                kind = "reject_once" if a.deny else "allow_once"
                opt = next((o for o in m["params"]["options"] if o["kind"] == kind), m["params"]["options"][0])
                tc = m["params"]["toolCall"]
                print(f"\n[permission] {tc.get('title')} {tc.get('locations')} → {opt['optionId']}")
                send({"jsonrpc": "2.0", "id": m["id"],
                      "result": {"outcome": {"outcome": "selected", "optionId": opt["optionId"]}}})
            elif m.get("method") == "session/update":
                u = m["params"]["update"]
                kind = u.get("sessionUpdate")
                if kind == "agent_message_chunk":
                    print(u["content"].get("text", ""), end="", flush=True)
                elif kind == "tool_call":
                    print(f"\n[tool] {u.get('title')}  {json.dumps(u.get('rawInput'))[:200]}")
                elif kind == "tool_call_update" and u.get("content"):
                    for c in u["content"]:
                        text = (c.get("content") or {}).get("text") or c.get("newText") or ""
                        if text:
                            print(f"[tool output] {text[:400]}")
            elif "method" in m and "id" in m:  # some other agent→client request we don't implement
                send({"jsonrpc": "2.0", "id": m["id"], "error": {"code": -32601, "message": "not implemented"}})

    threading.Thread(target=reader, daemon=True).start()

    init = request(1, "initialize", {"protocolVersion": 1, "clientCapabilities": {
        "fs": {"readTextFile": False, "writeTextFile": False}, "terminal": False}})
    print(f"<< initialize: {(init or {}).get('agentInfo')}")
    new = request(2, "session/new", {"cwd": a.cwd, "mcpServers": [FAKE_AIR_MCP]})
    if not new:
        return 1
    sid = new["sessionId"]
    print(f"<< session/new: {sid}")
    if a.prompt:
        res = request(3, "session/prompt", {"sessionId": sid, "prompt": [{"type": "text", "text": a.prompt}]})
        print(f"\n<< stopReason: {(res or {}).get('stopReason')}")
    proc.stdin.close()
    proc.wait(timeout=10)
    return 0


if __name__ == "__main__":
    sys.exit(main())
