#!/usr/bin/env python3
"""Transparent ACP proxy (step 1 of notes/air-integration-checklist.md).

    JetBrains Air ──stdio──▶ acp_proxy ──stdio──▶ downstream ACP agent

ACP is newline-delimited JSON-RPC over stdio, with requests in both directions (Air → agent:
initialize, session/new, session/prompt, ...; agent → Air: session/update, session/request_permission,
fs/*, terminal/*). This proxy relays every line unchanged and logs it as JSONL.

Rule: stdout carries ACP messages only. Diagnostics go to stderr or the log file.

The log holds the real, unsanitized traffic (prompts, file contents), so it is written with mode 0600
under ~/.cache/mpg/logs, outside any repo.

Usage:
    acp_proxy.py [--log PATH] --downstream CMD [ARGS...]
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import signal
import sys
import threading
import time
from pathlib import Path

AIR_TO_AGENT = "AIR→AGENT"
AGENT_TO_AIR = "AGENT→AIR"

# ACP lines can carry whole files or base64 images; asyncio's default 64 KiB line limit is far too small.
LINE_LIMIT = 64 * 1024 * 1024


def log_err(msg: str) -> None:
    print(f"[gateway-acp] {msg}", file=sys.stderr, flush=True)


class TrafficLog:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self.f = os.fdopen(fd, "a", encoding="utf-8", errors="surrogateescape")
        self.path = path

    def write(self, direction: str, line: bytes) -> None:
        text = line.decode("utf-8", errors="surrogateescape").rstrip("\r\n")
        try:
            msg = json.loads(text)
        except ValueError:
            msg = None
        entry = {"ts": round(time.time(), 3), "dir": direction}
        if isinstance(msg, dict):
            entry["id"] = msg.get("id")
            entry["method"] = msg.get("method")
            entry["msg"] = msg
        else:
            entry["raw"] = text  # not JSON: worth noticing, it would break a strict client
        self.f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        self.f.flush()

    def note(self, text: str) -> None:
        self.f.write(json.dumps({"ts": round(time.time(), 3), "dir": "PROXY", "note": text}) + "\n")
        self.f.flush()


def handle(direction: str, line: bytes) -> bytes:
    """Hook for steps 2–4 (rewrite cwd, sanitize prompts, restore answers). Identity for now."""
    return line


async def pump(direction: str, reader, write, log: TrafficLog) -> None:
    while True:
        try:
            line = await reader.readline()
        except ValueError:  # a single line over LINE_LIMIT
            log.note(f"{direction}: line over {LINE_LIMIT} bytes, stopping relay")
            raise
        if not line:
            return
        log.write(direction, line)
        await write(handle(direction, line))


class StdinReader:
    """readline() over our stdin, whatever it is (pipe, file, tty). A daemon thread does the blocking
    reads, so a still-open stdin never keeps the process alive after the agent is gone."""

    def __init__(self):
        loop = asyncio.get_running_loop()
        self.queue: asyncio.Queue[bytes] = asyncio.Queue()

        def feed():
            for line in iter(sys.stdin.buffer.readline, b""):
                loop.call_soon_threadsafe(self.queue.put_nowait, line)
            loop.call_soon_threadsafe(self.queue.put_nowait, b"")

        threading.Thread(target=feed, daemon=True).start()

    async def readline(self) -> bytes:
        return await self.queue.get()


async def run(downstream: list[str], log: TrafficLog) -> int:
    proc = await asyncio.create_subprocess_exec(
        *downstream,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=None,  # inherit: the agent's stderr ends up wherever Air puts ours
        limit=LINE_LIMIT,
    )
    log.note(f"spawned pid={proc.pid}: {downstream}")
    log_err(f"downstream pid {proc.pid}, traffic log {log.path}")

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, lambda: proc.returncode is None and proc.terminate())

    async def to_agent(data: bytes) -> None:
        proc.stdin.write(data)
        await proc.stdin.drain()

    out = sys.stdout.buffer

    async def to_air(data: bytes) -> None:
        out.write(data)
        out.flush()

    air_in = StdinReader()
    up = asyncio.create_task(pump(AIR_TO_AGENT, air_in, to_agent, log))
    down = asyncio.create_task(pump(AGENT_TO_AIR, proc.stdout, to_air, log))

    done, _ = await asyncio.wait({up, down}, return_when=asyncio.FIRST_COMPLETED)
    if up in done:
        # Air closed our stdin: close the agent's, give it a moment, then make sure it is gone.
        log.note("Air closed stdin")
        if proc.stdin and not proc.stdin.is_closing():
            proc.stdin.close()
        try:
            await asyncio.wait_for(proc.wait(), timeout=3)
        except asyncio.TimeoutError:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), timeout=3)
            except asyncio.TimeoutError:
                proc.kill()
    # Flush whatever the agent still had to say, then stop.
    try:
        await asyncio.wait_for(down, timeout=3)
    except (asyncio.TimeoutError, Exception):
        down.cancel()
    up.cancel()
    code = await proc.wait()
    log.note(f"downstream exited with {code}")
    for t in (up, down):
        if t.done() and not t.cancelled() and t.exception():
            log_err(f"relay error: {t.exception()!r}")
    return code if code >= 0 else 128 - code  # killed by signal N -> 128+N, like a shell


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--log", type=Path, default=os.environ.get("MPG_ACP_LOG"),
                    help="JSONL traffic log (default ~/.cache/mpg/logs/acp-<time>-<pid>.jsonl, or $MPG_ACP_LOG)")
    ap.add_argument("--downstream", nargs=argparse.REMAINDER, required=True,
                    help="downstream agent command; everything after this flag is passed to it")
    args = ap.parse_args()
    if not args.downstream:
        ap.error("--downstream needs a command")

    log_path = args.log or (Path.home() / ".cache/mpg/logs"
                            / f"acp-{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}.jsonl")
    log = TrafficLog(Path(log_path))
    try:
        return asyncio.run(run(args.downstream, log))
    except FileNotFoundError as e:
        log_err(f"cannot start downstream: {e}")
        log.note(f"cannot start downstream: {e}")
        return 127


if __name__ == "__main__":
    sys.exit(main())
