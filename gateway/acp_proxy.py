#!/usr/bin/env python3
"""ACP proxy: the transport half of Co-Co Mellum (privacy rules live in acp_gateway.py).

    JetBrains Air ──stdio──▶ acp_proxy ──stdio──▶ downstream ACP agent

ACP is newline-delimited JSON-RPC over stdio, with requests in both directions (Air → agent:
initialize, session/new, session/prompt, ...; agent → Air: session/update, session/request_permission,
fs/*, terminal/*). Every line goes through the gateway, which may rewrite it, answer it itself, or add
messages. Lines the gateway leaves untouched are relayed byte for byte. Fail closed: a line that is not a
JSON object is dropped, and a message the gateway fails on is never forwarded (a request gets an error reply,
a response is replaced by an error response, so neither side waits forever).

Rule: stdout carries ACP messages only. Diagnostics go to stderr or the log file.

The log holds the real, unsanitized traffic (prompts, file contents), so it is written with mode 0600
under $MPG_LOGS, else $MPG_CACHE/logs (default ~/.cache/mpg/logs), outside any repo. Entries: "dir" is the wire a message arrived on
(AIR→AGENT / AGENT→AIR) or PROXY→AIR / PROXY→AGENT for messages the gateway made up; "forwarded": true
marks the rewritten version of a message as it was actually sent on.

Usage:
    acp_proxy.py [--log PATH] [--transparent] --downstream CMD [ARGS...]
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import os
import signal
import sys
import threading
import time
from pathlib import Path

import rules
import sandbox
from acp_gateway import AGENT, AIR, Gateway, Out, error_reply, log_err
from shadow import CACHE

AIR_TO_AGENT = "AIR→AGENT"
AGENT_TO_AIR = "AGENT→AIR"

# ACP lines can carry whole files or base64 images; asyncio's default 64 KiB line limit is far too small.
LINE_LIMIT = 64 * 1024 * 1024


class TrafficLog:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self.f = os.fdopen(fd, "a", encoding="utf-8", errors="surrogateescape")
        self.path = path

    def write(self, direction: str, line: bytes | None = None, msg=None, **extra) -> None:
        entry = {"ts": round(time.time(), 3), "dir": direction, **extra}
        if msg is None and line is not None:
            text = line.decode("utf-8", errors="surrogateescape").rstrip("\r\n")
            try:
                msg = json.loads(text)
            except ValueError:
                entry["raw"] = text  # not JSON: worth noticing, it would break a strict client
        if isinstance(msg, dict):
            entry.update(id=msg.get("id"), method=msg.get("method"), msg=msg)
        self.f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        self.f.flush()

    def note(self, text: str) -> None:
        self.f.write(json.dumps({"ts": round(time.time(), 3), "dir": "PROXY", "note": text},
                                ensure_ascii=False) + "\n")
        self.f.flush()


class StdinReader:
    """readline() over our stdin, whatever it is (pipe, file, tty). A daemon thread does the blocking
    reads, so a still-open stdin never keeps the process alive after the agent is gone (the process then
    ends through exit_now)."""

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


class Router:
    def __init__(self, gateway: Gateway | None, log: TrafficLog, write_air, write_agent):
        self.gw, self.log = gateway, log
        self.writers = {AIR: write_air, AGENT: write_agent}

    async def route(self, direction: str, line: bytes) -> None:
        self.log.write(direction, line)
        sender, source_target = (AIR, AGENT) if direction == AIR_TO_AGENT else (AGENT, AIR)
        try:
            msg = json.loads(line)
        except ValueError:
            msg = None
        if self.gw is None:
            await self.writers[source_target](line)
            return
        if not isinstance(msg, dict):  # invalid JSON, a batch, ...: the gateway can't check it
            self.log.note(f"{direction}: dropped a line that is not a JSON object")
            return
        before = json.dumps(msg, sort_keys=True)
        handler = self.gw.from_air if direction == AIR_TO_AGENT else self.gw.from_agent
        try:
            outs: list[Out] = await handler(msg)
        except Exception as e:  # fail closed: never forward a message the rules could not handle
            log_err(f"{direction}: gateway error, message dropped: {e!r}")
            self.log.note(f"{direction}: gateway error, message dropped: {e!r}")
            if "id" not in msg:
                return  # a notification: nobody waits for it
            reply = error_reply(msg, "the gateway could not process this message")
            # A failed request is answered to its sender; a failed response still reaches its requester.
            target = sender if msg.get("method") else source_target
            outs = [Out(target, reply, True)]
        for out in outs:
            if out.synthetic:
                self.log.write("PROXY→AIR" if out.target == AIR else "PROXY→AGENT", msg=out.msg)
                data = json.dumps(out.msg, ensure_ascii=False).encode("utf-8", "surrogateescape") + b"\n"
            elif out.target == source_target and json.dumps(out.msg, sort_keys=True) == before:
                data = line  # untouched: relay the original bytes
            else:
                self.log.write(direction, msg=out.msg, forwarded=True)
                data = json.dumps(out.msg, ensure_ascii=False).encode("utf-8", "surrogateescape") + b"\n"
            await self.writers[out.target](data)


async def pump(direction: str, reader, router: Router) -> None:
    while True:
        try:
            line = await reader.readline()
        except ValueError:  # a single line over LINE_LIMIT
            router.log.note(f"{direction}: line over {LINE_LIMIT} bytes, stopping relay")
            raise
        if not line:
            return
        await router.route(direction, line)


# The agent can run `env`: never hand it the gateway's own configuration, above all MELLUM_KEY.
SCRUBBED_ENV_PREFIXES = ("MELLUM_", "MPG_", "GATEWAY_")


async def run(downstream: list[str], log: TrafficLog, transparent: bool) -> int:
    env = {k: v for k, v in os.environ.items() if not k.startswith(SCRUBBED_ENV_PREFIXES)}
    argv = downstream
    if not transparent:
        if sandbox.enabled():
            try:
                argv, env, notes = sandbox.wrap(downstream, CACHE, env)
            except sandbox.SandboxError as e:
                log_err(f"refusing to start: {e}")
                log.note(f"refusing to start: {e}")
                return 1
            log.note(f"sandbox: {' '.join(argv)}")  # the command only; env (token) is never logged
            for n in notes:
                log.note(f"sandbox: {n}")
            log_err("agent sandboxed with bwrap")
        else:
            log.note("sandbox OFF (MPG_SANDBOX=0): the agent can read files outside the shadow copy via relative paths")
            log_err("WARNING: sandbox off (MPG_SANDBOX=0)")
    cwd = None
    if not transparent and not sandbox.enabled():
        # Unsandboxed the agent would inherit our cwd, possibly the real project: start it in the shadow root.
        cwd = CACHE / "shadow"
        cwd.mkdir(parents=True, exist_ok=True, mode=0o700)
    proc = await asyncio.create_subprocess_exec(
        *argv,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=None,  # inherit: the agent's stderr ends up wherever Air puts ours
        limit=LINE_LIMIT,
        env=env,
        cwd=cwd,
    )
    log.note(f"spawned pid={proc.pid}: {downstream}" + (" (transparent)" if transparent else ""))
    log_err(f"downstream pid {proc.pid}, traffic log {log.path}")

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, lambda: proc.returncode is None and proc.terminate())

    # Both pumps may write to either side (the gateway answers requests itself), so serialize writes.
    agent_lock, air_lock = asyncio.Lock(), asyncio.Lock()

    async def to_agent(data: bytes) -> None:
        async with agent_lock:
            proc.stdin.write(data)
            await proc.stdin.drain()

    out = sys.stdout.buffer

    async def to_air(data: bytes) -> None:
        async with air_lock:
            out.write(data)
            out.flush()

    router = Router(None if transparent else Gateway(note=log.note), log, to_air, to_agent)
    up = asyncio.create_task(pump(AIR_TO_AGENT, StdinReader(), router))
    down = asyncio.create_task(pump(AGENT_TO_AIR, proc.stdout, router))

    done, _ = await asyncio.wait({up, down}, return_when=asyncio.FIRST_COMPLETED)
    # Whichever side ended (Air closed our stdin, the agent its stdout, or a pump failed), the agent must not
    # outlive the relay: with its stdin still open it would keep running, and proc.wait() below never return.
    log.note("Air closed stdin" if up in done else "agent output ended")
    await stop_agent(proc)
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
            log.note(f"relay error: {t.exception()!r}")
    return code if code >= 0 else 128 - code  # killed by signal N -> 128+N, like a shell


async def stop_agent(proc) -> None:
    """Close the agent's stdin and give it a moment to exit, then terminate it, then kill it."""
    if proc.stdin and not proc.stdin.is_closing():
        proc.stdin.close()
    for escalate in (None, proc.terminate, proc.kill):
        if escalate:
            with contextlib.suppress(ProcessLookupError):  # it exited in the meantime
                escalate()
        try:
            await asyncio.wait_for(proc.wait(), timeout=3)
            return
        except asyncio.TimeoutError:
            pass


def log_dir() -> Path:
    """Where traffic logs go: $MPG_LOGS, else $MPG_CACHE/logs. Shared with the live gateway."""
    return Path(os.environ.get("MPG_LOGS") or rules.cache_dir() / "logs")


def exit_now(code: int):
    """Exit without the interpreter's shutdown. StdinReader's daemon thread may still be blocked reading our
    stdin (Air keeps it open after the agent died); a normal exit then aborts with 'Fatal Python error: could
    not acquire lock for <stdin>' (SIGABRT) and the agent's exit code is lost."""
    for f in (sys.stdout, sys.stderr):
        with contextlib.suppress(OSError, ValueError):
            f.flush()
    os._exit(code)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--log", type=Path, default=os.environ.get("MPG_ACP_LOG"),
                    help="JSONL traffic log (default $MPG_LOGS or $MPG_CACHE/logs, i.e. ~/.cache/mpg/logs, "
                         "/acp-<time>-<pid>.jsonl; or $MPG_ACP_LOG)")
    ap.add_argument("--transparent", action="store_true",
                    help="relay and log only, no privacy rules (step 1 behaviour, for debugging)")
    ap.add_argument("--downstream", nargs=argparse.REMAINDER, required=True,
                    help="downstream agent command; everything after this flag is passed to it")
    args = ap.parse_args()
    if not args.downstream:
        ap.error("--downstream needs a command")

    log_path = args.log or log_dir() / f"acp-{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}.jsonl"
    log = TrafficLog(Path(log_path))
    try:
        return asyncio.run(run(args.downstream, log, args.transparent))
    except FileNotFoundError as e:
        log_err(f"cannot start downstream: {e}")
        log.note(f"cannot start downstream: {e}")
        return 127


if __name__ == "__main__":
    exit_now(main())
