#!/usr/bin/env python3
"""Co-Co Mellum Live: the ACP side of the live gateway (notes/live-gateway.md, "ACP side").

    JetBrains Air ──ACP/stdio──▶ live_gateway ──ACP/stdio──▶ Copilot CLI ──HTTPS_PROXY──▶ live_mitm ──▶ Copilot API
      real repo                  (scan in place,              real repo                  (mask requests,
                                  turn notices)                                           restore streams)

No shadow copy: Copilot works on the real repo, and the privacy work happens one layer lower, in the
model traffic (live_mitm.py). This side only
  * starts an in-place repo scan at session/new / session/load (so the first model call already knows the
    repo's secrets; the proxy waits on the ScanGate),
  * adds one notice line per turn: model calls, masked secrets, blocked telemetry, the scan, and warnings
    when a finished turn made no model call through the proxy (Copilot bypassing it), when the project's
    vault can't be opened (its requests are then refused) and when the sandboxed agent can't edit the repo,
  * starts the proxy and Copilot with HTTPS_PROXY / NODE_EXTRA_CA_CERTS, sandboxed (live_sandbox.py).
Every ACP message is relayed unchanged; nothing to restore here, Copilot only ever receives restored text.

Rule as in acp_proxy.py: stdout carries ACP messages only. Diagnostics go to stderr or the traffic log.

Usage:
    live_gateway.py [--log PATH] --downstream CMD [ARGS...]
"""

from __future__ import annotations

import argparse
import asyncio
import os
import secrets
import signal
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(1, str(Path(__file__).resolve().parent.parent / "gateway"))  # shared ACP/sandbox/shadow modules
import live_sandbox  # noqa: E402
import rules  # noqa: E402
from acp_gateway import AGENT, AIR, Out, chunk  # noqa: E402
from acp_proxy import (AGENT_TO_AIR, AIR_TO_AGENT, LINE_LIMIT, SCRUBBED_ENV_PREFIXES, Router,  # noqa: E402
                       StdinReader, TrafficLog, exit_now, log_dir, pump, stop_agent)
from live_vault import PLACEHOLDER, ScanGate, Vault, VaultSet  # noqa: E402
from sandbox import SandboxError  # noqa: E402

PREFIX = "🔒 Co-Co Mellum Live:"
MAX_LISTED = 10  # placeholders named in a notice; the rest is "…"
# Also scrubbed from the agent's env: anything that would let a request skip our proxy.
SCRUBBED_ENV_NAMES = {"NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy"}
PROXY_VARS = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy")
# ...and set again to loopback only: plain-http localhost traffic (the agent curling its own dev server)
# never leaves the machine, and the proxy would answer it 405.
LOOPBACK_NO_PROXY = "localhost,127.0.0.1,::1"
STAT_KEYS = ("model_calls", "masked", "telemetry_blocked", "failed_closed", "upstream_errors", "kept_masked")


def log_err(msg: str) -> None:
    """acp_gateway.log_err with this gateway's name, so Air's agent log tells the two gateways apart."""
    print(f"[gateway-live] {msg}", file=sys.stderr, flush=True)


def notice(session_id: str, text: str) -> dict:
    """A line in Air's chat from the gateway (acp_gateway.notice with the Live prefix)."""
    return chunk(session_id, "agent_message_chunk", f"\n\n> **{PREFIX}** {text}\n\n")


def _ph_key(ph: str):
    m = PLACEHOLDER.match(ph)  # also "<SECRET_N> (tool)" entries
    return (0, int(m.group(1))) if m else (1, ph)


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


class ProjectVaults(VaultSet):
    """The VaultSet, failing closed for a project whose vault can't be opened (a corrupt rules or vault
    file). VaultSet.for_root then raises and registers nothing, so resolve() would hand that project's
    requests the no-project vault, which knows none of its secrets. Here the sessions of such a project, and
    every request not tied to a working project while one is broken, resolve to None: the proxy refuses them."""

    def __init__(self, *args, **kwargs):
        self._broken: set[str] = set()          # real paths whose vault failed to open
        self._session_ok: dict[str, bool] = {}  # sessionId → its project's vault opened
        super().__init__(*args, **kwargs)

    def for_root(self, root) -> Vault:
        real = os.path.realpath(root)
        try:
            v = super().for_root(root)
        except Exception:
            with self._lock:
                self._broken.add(real)
            raise
        with self._lock:
            self._broken.discard(real)  # fixed since: a new session of it works again
        return v

    def bind_session(self, session_id: str, root) -> Vault:
        try:
            v = super().bind_session(session_id, root)
        except Exception:
            with self._lock:
                self._session_ok[session_id] = False
            raise
        with self._lock:
            self._session_ok[session_id] = True
        return v

    def resolve(self, ids=()) -> Vault | None:
        with self._lock:
            for i in ids:
                ok = self._session_ok.get(i)
                if ok is False:
                    return None
                if ok:
                    return super().resolve([i])
            return None if self._broken else super().resolve(ids)


class LiveGateway:
    def __init__(self, vault, stats, scan_gate, note=lambda text: None, can_see=None):
        self.vault, self.stats, self.gate = vault, stats, scan_gate
        self.note = note                                   # writes to the traffic log
        self.can_see = can_see                             # sandbox on: path → agent can work there
        self.broken: dict[str, Exception] = {}             # sessionId → why its project vault didn't open
        self.sandbox_warned: set[str] = set()              # sessions told their repo is outside the sandbox
        self.pending_new: dict = {}                        # session/new request id → scan key
        self.prompts: dict = {}                            # session/prompt request id → (sessionId, snapshot)
        self.session_root: dict[str, str] = {}             # sessionId → scan key (real path of cwd)
        self.scan_reported: set[str] = set()               # sessions whose scan was already in a notice
        self.scans: dict[str, dict | BaseException | None] = {}  # scan key → stats, error, None = running
        self._lock = threading.Lock()

    # ── repo scan ──────────────────────────────────────────────────────────────────────────────────

    def _start_scan(self, cwd: str) -> str:
        key = os.path.realpath(cwd)
        with self._lock:
            if key in self.scans and self.scans[key] is None:
                return key  # already scanning this repo
            self.scans[key] = None
        # Registered before the message is forwarded: Copilot can't make a model call before the gate holds.
        self.gate.start(key)

        def work():
            # The gate opens last: whoever waited on it (the proxy, a turn notice) then sees the scan's
            # result and its log line, not "still running".
            try:
                try:
                    result = self._vault(key).scan_repo(key)
                    msg = (f"scan {key}: {result['files']} files ({result['scanned']} read, "
                           f"{result['cached']} cached), {result['values_found']} values, "
                           f"{result['new_values']} new, {result['seconds']} s")
                except BaseException as e:  # reported in the next turn notice; the relay goes on
                    result, msg = e, f"scan {key} failed: {e!r}"
                with self._lock:
                    self.scans[key] = result
                try:
                    log_err(msg)
                    self.note(msg)
                except Exception:
                    pass
            finally:
                self.gate.done(key)

        threading.Thread(target=work, name=f"scan {key}", daemon=True).start()
        return key

    def _vault(self, root: str):
        """The project's own vault (live_vault.VaultSet); a plain Vault is shared (tests)."""
        return self.vault.for_root(root) if hasattr(self.vault, "for_root") else self.vault

    def _bind(self, sid: str, key: str) -> None:
        """sessionId → project, here for the notices and in the VaultSet for the proxy (Copilot sends the
        same id in its request headers). A vault that can't be opened is reported, not raised: ProjectVaults
        then refuses the session's requests, and every turn notice says so."""
        self.session_root[sid] = key
        if hasattr(self.vault, "bind_session"):
            try:
                self.vault.bind_session(sid, key)
                self.broken.pop(sid, None)
            except Exception as e:
                self.broken[sid] = e
                msg = f"live gateway: cannot open the vault of {key} for session {sid}: {e!r}; its requests are refused"
                log_err(msg)
                self.note(msg)
        if self.can_see and not self.can_see(key):
            log_err(f"live gateway: {key} is outside $HOME and MPG_SANDBOX_RW: the sandboxed agent can't edit it")

    def _scan_text(self, sid: str) -> str | None:
        key = self.session_root.get(sid)
        if key is None or sid in self.scan_reported:
            return None
        if sid in self.broken:  # the scan failed the same way; its "detector only" text would be wrong
            self.scan_reported.add(sid)
            return None
        with self._lock:
            result = self.scans.get(key)
        if result is None:
            return "repo scan still running."
        self.scan_reported.add(sid)
        if isinstance(result, BaseException):
            return f"⚠️ repo scan failed ({result}); secrets are only masked as the detector finds them per request."
        return (f"scanned {result['files']} files in place, {_plural(result['values_found'], 'secret value')} "
                f"known, {result['seconds']} s.")

    # ── turn notice ────────────────────────────────────────────────────────────────────────────────

    def _turn_notice(self, sid: str, before: dict, result) -> Out:
        after = self.stats.snapshot()
        d = {k: int(after.get(k, 0)) - int(before.get(k, 0)) for k in STAT_KEYS}
        new = sorted(set(after.get("placeholders", [])) - set(before.get("placeholders", [])), key=_ph_key)
        parts = [f"{_plural(d['model_calls'], 'model call') if d['model_calls'] else 'no model calls'} this turn"]
        masked = f"{_plural(d['masked'], 'secret occurrence')} masked"
        if new:
            listed = ", ".join(new[:MAX_LISTED]) + (", …" if len(new) > MAX_LISTED else "")
            masked += f" (first sent this turn: {listed})"
        parts.append(masked)
        kept = sorted(set(after.get("kept", [])) - set(before.get("kept", [])), key=_ph_key)
        if kept:
            listed = ", ".join(kept[:MAX_LISTED]) + (", …" if len(kept) > MAX_LISTED else "")
            parts.append(f"⚠️ kept masked in shell/web tool calls: {listed} (secrets are put back only into "
                         f"file edits and text)")
        if d["telemetry_blocked"]:
            parts.append(f"telemetry blocked {d['telemetry_blocked']}×")
        if d["failed_closed"]:
            parts.append(f"⚠️ {_plural(d['failed_closed'], 'request')} not sent (failed closed)")
        if d["upstream_errors"]:
            parts.append(_plural(d["upstream_errors"], "upstream error"))
        text = ", ".join(parts) + "."
        if sid in self.broken:
            text += (f" ⚠️ this project's vault could not be opened ({self.broken[sid]}); the gateway refuses "
                     f"its model requests until that is fixed.")
        scan = self._scan_text(sid)
        if scan:
            text += " " + scan[0].upper() + scan[1:]
        root = self.session_root.get(sid)
        if self.can_see and root and sid not in self.sandbox_warned and not self.can_see(root):
            self.sandbox_warned.add(sid)
            text += (f" ⚠️ {root} is outside $HOME and not in MPG_SANDBOX_RW, so the sandboxed Copilot can't "
                     f"edit it; add it to MPG_SANDBOX_RW in acp.json.")
        stop = result.get("stopReason") if isinstance(result, dict) else None
        if stop == "end_turn" and d["model_calls"] <= 0:
            text += " ⚠️ no model call went through the gateway this turn; Copilot may be bypassing the proxy."
        self.note(f"turn end {sid}: {text}")
        return Out(AIR, notice(sid, text), True)

    # ── AIR → AGENT ────────────────────────────────────────────────────────────────────────────────

    async def from_air(self, msg: dict) -> list[Out]:
        method = msg.get("method")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        try:
            if method in ("session/new", "session/load") and isinstance(params.get("cwd"), str):
                key = self._start_scan(params["cwd"])
                if method == "session/new" and "id" in msg:
                    self.pending_new[msg["id"]] = key
                elif isinstance(params.get("sessionId"), str):
                    self._bind(params["sessionId"], key)
                    self.scan_reported.discard(params["sessionId"])
            elif method == "session/prompt" and "id" in msg and isinstance(params.get("sessionId"), str):
                self.prompts[msg["id"]] = (params["sessionId"], self.stats.snapshot())
        except Exception as e:  # bookkeeping only: never stop the relay for it
            log_err(f"live gateway: {method}: {e!r}")
            self.note(f"live gateway: {method}: {e!r}")
        return [Out(AGENT, msg)]

    # ── AGENT → AIR ────────────────────────────────────────────────────────────────────────────────

    async def from_agent(self, msg: dict) -> list[Out]:
        out: list[Out] = []
        if "method" not in msg and "id" in msg:  # a response to an Air request
            result = msg.get("result")
            key = self.pending_new.pop(msg["id"], None)
            if key and isinstance(result, dict) and isinstance(result.get("sessionId"), str):
                try:
                    self._bind(result["sessionId"], key)
                except Exception as e:  # bookkeeping only: never stop the relay for it
                    log_err(f"live gateway: binding session {result['sessionId']} failed: {e!r}")
                    self.note(f"live gateway: binding session {result['sessionId']} failed: {e!r}")
            try:
                turn = self.prompts.pop(msg["id"], None)
                if turn:  # turn over (any stopReason, also an error): the notice goes before the result
                    out.append(self._turn_notice(turn[0], turn[1], result))
            except Exception as e:
                log_err(f"live gateway: turn notice failed: {e!r}")
                self.note(f"live gateway: turn notice failed: {e!r}")
        out.append(Out(AIR, msg))
        return out


# ── process ────────────────────────────────────────────────────────────────────────────────────────

def downstream_env(base: dict, proxy_url: str, ca_cert: Path) -> dict:
    """The agent's environment: no gateway config (the agent can run `env`; above all no MELLUM_KEY), no
    proxy bypasses except loopback, every other HTTP(S) request through our proxy, ca_cert trusted (our
    CA, or trust_bundle()'s file when the user already had extra CAs)."""
    env = {k: v for k, v in base.items()
           if not k.startswith(SCRUBBED_ENV_PREFIXES) and k not in SCRUBBED_ENV_NAMES}
    for k in PROXY_VARS:
        env[k] = proxy_url
    env["NO_PROXY"] = env["no_proxy"] = LOOPBACK_NO_PROXY
    env["NODE_EXTRA_CA_CERTS"] = str(ca_cert)
    env["COPILOT_AUTO_UPDATE"] = "false"  # a self-update would fetch past the proxy's assumptions mid-session
    return env


def trust_bundle(base: dict, ca_cert: Path) -> Path:
    """The file for the agent's NODE_EXTRA_CA_CERTS. NODE_EXTRA_CA_CERTS replaces any earlier value, so a
    user's own extra CA (a TLS-intercepting corporate proxy, which we chain to) would be lost and Copilot
    would reject the hosts we only tunnel (api.github.com: auth). Then: that PEM plus ours, in
    bundle.pem next to ca.pem (the sandbox binds whichever file this returns)."""
    extra = base.get("NODE_EXTRA_CA_CERTS")
    if not extra or not os.path.isfile(extra):
        return ca_cert
    if os.path.realpath(extra) == os.path.realpath(ca_cert):
        return ca_cert
    pem = Path(extra).read_bytes()
    bundle = Path(ca_cert).with_name("bundle.pem")
    rules.write_private(bundle, pem.rstrip(b"\n") + b"\n" + Path(ca_cert).read_bytes())
    return bundle


def _key_values(text: str) -> list[str]:
    """The CA key as vault values: the whole PEM text and each base64 line, so even a partial `cat` of the
    key file reaches the model only as placeholders."""
    lines = [ln.strip() for ln in text.splitlines()]
    return [text, text.strip()] + [ln for ln in lines if len(ln) >= 16 and not ln.startswith("-----")]


async def run(downstream: list[str], log: TrafficLog) -> int:
    def refuse(why: str) -> int:
        log_err(f"refusing to start: {why}")
        log.note(f"refusing to start: {why}")
        return 1

    cache = rules.cache_dir()
    try:
        vault = ProjectVaults(cache / "live" / "vaults")  # one vault per project; validates MPG_DETECTOR (no mellum)
    except ValueError as e:
        return refuse(str(e))
    telemetry = os.environ.get("MPG_LIVE_TELEMETRY", "block")
    if telemetry not in ("block", "mask"):
        return refuse(f"MPG_LIVE_TELEMETRY must be 'block' or 'mask', not {telemetry!r}")
    try:
        scan_wait = float(os.environ["MPG_LIVE_SCAN_WAIT"]) if os.environ.get("MPG_LIVE_SCAN_WAIT") else None
    except ValueError:
        return refuse("MPG_LIVE_SCAN_WAIT must be a number of seconds")

    from live_mitm import LiveProxy, Stats  # here, so the ACP side imports without the proxy module

    stats, gate = Stats(), ScanGate()
    logs = log_dir()
    upstream = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or None
    try:
        proxy = LiveProxy(vault, stats, ca_dir=cache / "live" / "ca", log_dir=logs,
                          token=secrets.token_urlsafe(24), telemetry=telemetry, scan_gate=gate,
                          upstream_proxy=upstream, scan_wait=scan_wait)
        proxy.ca.ensure()
        # Mask-only: masked if it ever shows up, but never restored into an answer (a tool call).
        vault.add_mask_only(_key_values(Path(proxy.ca.key).read_text(encoding="utf-8")))
        port = proxy.start()
    except Exception as e:  # no proxy, no agent: it must never talk to the model unmasked
        return refuse(f"cannot set up the proxy or its CA: {e!r}")
    log.note(f"proxy on 127.0.0.1:{port}, CA {proxy.ca.cert}, detector {vault.detector}, telemetry {telemetry}"
             + (", chained to the original HTTPS_PROXY" if upstream else ""))
    log_err(f"proxy on 127.0.0.1:{port}, detector {vault.detector}")

    try:
        try:
            trust = trust_bundle(dict(os.environ), Path(proxy.ca.cert))
        except OSError as e:  # our CA alone still works for the masked hosts; only tunnelled ones may fail
            trust = Path(proxy.ca.cert)
            log.note(f"cannot bundle NODE_EXTRA_CA_CERTS with the gateway CA ({e!r}); trusting the gateway CA only")
            log_err(f"WARNING: NODE_EXTRA_CA_CERTS not kept for the agent: {e}")
        env = downstream_env(dict(os.environ), proxy.proxy_url, trust)
        argv, can_see = downstream, None
        if os.environ.get("MPG_SANDBOX", "1") != "0":
            try:
                # A custom log dir is hidden too, unless it is $HOME or above (that would hide the repo).
                hide = [log.path] + ([logs] if not Path.home().is_relative_to(logs) else [])
                argv, env, notes = live_sandbox.wrap(downstream, env, cache, trust, hide=hide)
            except SandboxError as e:
                return refuse(str(e))
            log.note(f"sandbox: {' '.join(argv)}")  # the command only; env (token, proxy URL) is never logged
            for n in notes:
                log.note(f"sandbox: {n}")
            log_err("agent sandboxed with bwrap")
            can_see = live_sandbox.agent_can_write
        else:
            log.note("sandbox OFF (MPG_SANDBOX=0): the agent can read the vault, the CA key and your credentials")
            log_err("WARNING: sandbox off (MPG_SANDBOX=0)")
        gateway = LiveGateway(vault, stats, gate, note=log.note, can_see=can_see)
        return await _relay(argv, downstream, env, log, gateway)
    finally:
        proxy.stop()
        log.note(f"proxy stats: {stats.snapshot()}")


async def _relay(argv: list[str], downstream: list[str], env: dict, log: TrafficLog, gateway: LiveGateway) -> int:
    """acp_proxy.run's process and pump loop (copied: acp_proxy.py stays untouched)."""
    proc = await asyncio.create_subprocess_exec(
        *argv,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=None,  # inherit: the agent's stderr ends up wherever Air puts ours
        limit=LINE_LIMIT,
        env=env,
    )
    log.note(f"spawned pid={proc.pid}: {downstream}")
    log_err(f"downstream pid {proc.pid}, traffic log {log.path}")

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, lambda: proc.returncode is None and proc.terminate())

    # Both pumps may write to either side (the gateway adds notices), so serialize writes.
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

    router = Router(gateway, log, to_air, to_agent)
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


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--log", type=Path, default=os.environ.get("MPG_LIVE_ACP_LOG"),
                    help="JSONL traffic log (default $MPG_LOGS or $MPG_CACHE/logs, i.e. ~/.cache/mpg/logs, "
                         "/acp-live-<time>-<pid>.jsonl; or $MPG_LIVE_ACP_LOG)")
    ap.add_argument("--downstream", nargs=argparse.REMAINDER, required=True,
                    help="downstream agent command; everything after this flag is passed to it")
    args = ap.parse_args()
    if not args.downstream:
        ap.error("--downstream needs a command")

    # Same log dir as the proxy's log (run()), so MPG_CACHE / MPG_LOGS move both (and tests never touch ~).
    log_path = args.log or log_dir() / f"acp-live-{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}.jsonl"
    log = TrafficLog(Path(log_path))
    try:
        return asyncio.run(run(args.downstream, log))
    except FileNotFoundError as e:
        log_err(f"cannot start downstream: {e}")
        log.note(f"cannot start downstream: {e}")
        return 127


if __name__ == "__main__":
    exit_now(main())
