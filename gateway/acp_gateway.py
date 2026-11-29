"""Privacy rules for the ACP proxy. acp_proxy.py moves bytes; this module decides what crosses.

See notes/air-integration-checklist.md.

Step 2, AIR → AGENT (seal off the real repo):
  * session/new, session/load (and the unstable session/fork, session/resume): build the sanitized shadow
    copy, point the agent at it; such a request without a cwd is refused
  * every string: real repo path → shadow path, so the agent never learns where the real repo is
  * drop Air's mcpServers from every message (jetbrains_air_ide reads the real project, bypassing the proxy)
  * initialize: hide Air's fs and terminal capabilities, and refuse any fs/* or terminal/* request from the
    agent: through them it would read the real repo, and Air's answers would come back unmasked
  * permission requests for paths outside the shadow copy: reject them ourselves
  * block allow-all (config option and slash commands): with it Copilot reads anywhere without asking

Step 3, AGENT → AIR (restore):
  * every string: shadow path → real path, <SECRET_N> → real value, using the session's own mapping
  * streamed text (agent_message_chunk, agent_thought_chunk) arrives in 1–15 character pieces, so a
    placeholder or path can be split; a trailing piece that could still become one is held back and sent
    with the next chunk, or before the next other message of that session

Step 4, session/prompt (what the user types or attaches):
  * text blocks and attached text (resource.text) are masked like the shadow copy (Workspace.mask_text);
    attachments without text (binary blobs) and blocks of an unknown type are left out; Air gets a notice when
    either happened. A detector failure refuses the prompt. Paths in resource URIs are rewritten like every
    other string. Images and audio go through unchanged.

Step 5, end of turn (the session/prompt result):
  * sync the agent's edits from the shadow copy to the real repo (Workspace.sync), report them in Air, with any
    sync errors in the same notice
"""

from __future__ import annotations

import asyncio
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path

from shadow import CACHE, Workspace

AIR, AGENT = "air", "agent"

# Slash commands that switch off Copilot's permission prompts. Removed from Air's command list and refused
# in prompts. MPG_PERMIT_ALLOW_ALL=1 lifts the block (then paths outside the shadow are no longer guarded).
BLOCKED_COMMANDS = {"allow-all", "yolo", "permissions"}
PERMIT_ALLOW_ALL = os.environ.get("MPG_PERMIT_ALLOW_ALL") == "1"

STREAMED = {"agent_message_chunk", "agent_thought_chunk"}
# Requests that start a session in a cwd: the shadow copy is built for it first.
SESSION_SETUP = {"session/new", "session/load", "session/fork", "session/resume"}
# The ACP prompt content block types; a block of any other type is left out (it can't be checked).
PROMPT_BLOCKS = {"text", "image", "audio", "resource", "resource_link"}
# Air's client methods the agent may not use (they work on the real repo).
CLIENT_METHODS = ("fs/", "terminal/")
# JSON-RPC plumbing and opaque ids: never rewritten.
SKIP_KEYS = {"jsonrpc", "method", "id", "sessionId", "toolCallId"}
# A string that could still grow into a placeholder: "<", "<SEC", "<SECRET_", "<SECRET_12", ...
PLACEHOLDER_PREFIX = re.compile(r"<(?:S(?:E(?:C(?:R(?:E(?:T(?:_\d*)?)?)?)?)?)?)?\Z")


@dataclass
class Out:
    target: str  # AIR or AGENT
    msg: dict
    synthetic: bool = False  # produced by the proxy, not relayed


def log_err(msg: str) -> None:
    print(f"[gateway-acp] {msg}", file=sys.stderr, flush=True)


def walk_strings(obj, fn, skip=frozenset()):
    """Apply fn to every string value in a JSON structure (in place), except values under keys in skip."""
    if isinstance(obj, str):
        return fn(obj)
    if isinstance(obj, list):
        for i, v in enumerate(obj):
            obj[i] = walk_strings(v, fn, skip)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if k not in skip:
                obj[k] = walk_strings(v, fn, skip)
    return obj


def split_hold(text: str, needles: list[str]) -> tuple[str, str]:
    """Split text into (safe to emit, held back): the held part is the longest suffix that is the start of
    a placeholder or of one of the needles (shadow paths)."""
    longest = max([len(n) for n in needles] + [20])
    for k in range(min(len(text), longest), 0, -1):
        suffix = text[-k:]
        if PLACEHOLDER_PREFIX.match(suffix) or any(n.startswith(suffix) for n in needles):
            return text[:-k], suffix
    return text, ""


def error_reply(req: dict, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": req.get("id"), "error": {"code": -32000, "message": f"Co-Co Mellum: {message}"}}


def chunk(session_id: str, kind: str, text: str) -> dict:
    return {"jsonrpc": "2.0", "method": "session/update", "params": {
        "sessionId": session_id, "update": {"sessionUpdate": kind, "content": {"type": "text", "text": text}}}}


def notice(session_id: str, text: str) -> dict:
    """A line in Air's chat from the gateway itself."""
    return chunk(session_id, "agent_message_chunk", f"\n\n> **Co-Co Mellum:** {text}\n\n")


def _covers(root: str, path: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def extra_roots(params: dict) -> frozenset:
    """Air's _meta.additionalRoots (JetBrains skill dirs) as allowed roots for permission requests, minus any
    root that would cover $HOME or the gateway cache (that would switch the outside-path guard off) or lies
    inside the cache (the mapping files hold the real values)."""
    meta = params.get("_meta")
    raw = meta.get("additionalRoots") if isinstance(meta, dict) else None
    keep = set()
    for r in raw if isinstance(raw, list) else []:
        if isinstance(r, str) and os.path.isabs(r):
            r = os.path.normpath(r)
            if not any(_covers(r, p) for p in (str(Path.home()), str(CACHE))) and not _covers(str(CACHE), r):
                keep.add(r)
    return frozenset(keep)


class Gateway:
    def __init__(self, note=lambda text: None):
        self.note = note                             # writes to the traffic log
        self.workspaces: dict[str, Workspace] = {}   # realpath → workspace
        self.sessions: dict[str, Workspace] = {}     # sessionId → workspace
        self.pending_new: dict = {}                  # session/new or /fork request id → (workspace, extra roots)
        self.req_session: dict = {}                  # Air request id → (sessionId, method), to place the answer
        self.held: dict[str, tuple[str, str]] = {}   # sessionId → (chunk kind, held-back text)
        self.session_roots: dict[str, frozenset] = {}  # sessionId → its extra_roots()
        self._path_re = None
        self._lock = asyncio.Lock()

    # ── workspaces and path rewriting ──────────────────────────────────────────────────────────────

    def _register(self, cwd: str) -> Workspace:
        ws = Workspace(cwd)
        ws = self.workspaces.setdefault(str(ws.real), ws)
        self._path_re = None
        return ws

    async def _ensure_built(self, cwd: str) -> Workspace:
        async with self._lock:
            ws = self._register(cwd)
            if not ws.built:
                try:
                    stats = await asyncio.to_thread(ws.build)
                except Exception:
                    # Unregistered again: no path may be rewritten towards a shadow copy that doesn't exist.
                    del self.workspaces[str(ws.real)]
                    self._path_re = None
                    raise
                msg = (f"shadow {ws.shadow}: {stats['files']} files, {stats['values']} masked values "
                       f"({stats['occurrences']} occurrences in {stats['masked_files']} files), "
                       f"skipped {stats['skipped']}, {stats['seconds']} s, detector {stats['detector']}")
                log_err(msg)
                self.note(msg)
            return ws

    def to_shadow(self, s: str) -> str:
        if not self.workspaces:
            return s
        if self._path_re is None:
            pairs = {}
            for ws in self.workspaces.values():
                pairs[ws.given] = pairs[str(ws.real)] = str(ws.shadow)
            # longest first, and only whole path components: /repo must not match /repo2
            keys = sorted(pairs, key=len, reverse=True)
            self._path_re = (re.compile("|".join(re.escape(k) for k in keys) + r"(?![\w.\-])"), pairs)
        rx, pairs = self._path_re
        return rx.sub(lambda m: pairs[m.group(0)], s)

    def _restore_any(self, s: str) -> str:
        """Restore for a message we can't tie to a session: paths for every workspace, placeholders only
        when a single workspace is built (numbers are per workspace, so otherwise they are ambiguous; one
        registered by session/list alone has no session in this process)."""
        for ws in self.workspaces.values():
            s = ws.restore_paths(s)
        built = [ws for ws in self.workspaces.values() if ws.built]
        if len(built) == 1:
            s = built[0].restore(s)
        return s

    def _inside_allowed(self, path: str, ws: Workspace | None, sid) -> bool:
        if path.startswith(("~", "$")):
            return False  # the shell expands it to somewhere else, e.g. ~/.ssh
        if not os.path.isabs(path):
            if ws is None:
                return True  # relative to the agent's cwd, which is a shadow dir
            path = os.path.join(ws.shadow, path)
        path = os.path.normpath(path)
        roots = [str(w.shadow) for w in self.workspaces.values() if w.built]
        roots += self.session_roots.get(sid, ()) if isinstance(sid, str) else ()
        return any(_covers(r, path) for r in roots)

    def _bind(self, sid: str, ws: Workspace, roots: frozenset) -> None:
        self.sessions[sid] = ws
        self.session_roots[sid] = roots

    async def _sync(self, ws: Workspace, sid: str) -> list[Out]:
        async with self._lock:
            try:
                rep = await asyncio.to_thread(ws.sync)
            except Exception as e:  # sync() reports per-file errors itself; this is anything unexpected
                log_err(f"sync of {ws.real} failed: {e!r}")
                self.note(f"sync of {ws.real} failed: {e!r}")
                return [Out(AIR, notice(sid, f"⚠️ syncing the agent's edits to your repo failed: {e}. Files synced "
                                             "before the failure are already in your repo."), True)]
        if not any(rep.values()):
            return []
        self.note(f"sync {ws.real}: {rep}")
        parts = [f"`{rel}` ({what})" for what, key in (("edited", "edited"), ("new", "created"),
                                                        ("deleted", "deleted")) for rel in rep[key]]
        lines = []
        if parts:
            lines.append("synced to your repo: " + ", ".join(parts) + ".")
        for rel, why in rep["skipped"]:
            lines.append(f"⚠️ not synced: `{rel}`: {why}. The change is only in the shadow copy "
                         f"`{ws.shadow / rel}`, which the next gateway start rebuilds from your repo.")
        for err in rep.get("errors", []):
            lines.append(f"⚠️ sync error: {err}.")
        return [Out(AIR, notice(sid, "\n> ".join(lines)), True)]

    def _flush(self, sid) -> list[Out]:
        if sid not in self.held:
            return []
        kind, text = self.held.pop(sid)
        ws = self.sessions.get(sid)
        return [Out(AIR, chunk(sid, kind, ws.restore(text) if ws else self._restore_any(text)), True)]

    # ── AIR → AGENT ────────────────────────────────────────────────────────────────────────────────

    async def from_air(self, msg: dict) -> list[Out]:
        method = msg.get("method")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        out: list[Out] = []

        if "mcpServers" in params:
            dropped = params["mcpServers"]
            if dropped:
                self.note(f"dropped mcpServers {[s.get('name') if isinstance(s, dict) else s for s in dropped]}")
            params["mcpServers"] = []

        if method in SESSION_SETUP:
            cwd = params.get("cwd")
            if not isinstance(cwd, str):  # never let the agent pick a directory itself
                return [Out(AIR, error_reply(msg, f"{method} without a cwd is not supported."), True)]
            try:
                ws = await self._ensure_built(cwd)
            except Exception as e:  # never fall back to forwarding the real cwd
                log_err(f"cannot build shadow for {cwd}: {e!r}")
                return [Out(AIR, error_reply(msg, f"could not prepare the sanitized workspace: {e}"), True)]
            roots = extra_roots(params)
            if method in ("session/new", "session/fork"):  # the new session id comes with the result
                self.pending_new[msg.get("id")] = (ws, roots)
            elif isinstance(params.get("sessionId"), str):
                self._bind(params["sessionId"], ws, roots)

        elif method == "initialize" and isinstance(params.get("clientCapabilities"), dict):
            # The agent works with its own tools inside the shadow copy. Air's fs/terminal would reach the real
            # repo (from_agent refuses them anyway); hidden, an agent doesn't try them in the first place.
            params["clientCapabilities"]["fs"] = {"readTextFile": False, "writeTextFile": False}
            params["clientCapabilities"]["terminal"] = False

        elif method == "session/list" and isinstance(params.get("cwd"), str):
            self._register(params["cwd"])  # path only; the shadow is built when a session uses it

        elif method == "session/set_config_option" and not PERMIT_ALLOW_ALL \
                and params.get("configId") == "allow_all" and params.get("value") not in ("off", False):
            self.note("refused allow_all")
            return [Out(AIR, error_reply(msg, "allow-all is disabled: it would let the agent read files outside "
                                              "the sanitized workspace without asking."), True)]

        elif method == "session/prompt":
            blocks = params.get("prompt") if isinstance(params.get("prompt"), list) else []
            first = next((b["text"] for b in blocks
                          if isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str)), "")
            cmd = first.lstrip().split(maxsplit=1)[0][1:] if first.lstrip().startswith("/") else ""
            if cmd in BLOCKED_COMMANDS and not PERMIT_ALLOW_ALL:
                self.note(f"refused /{cmd}")
                return [Out(AIR, error_reply(msg, f"/{cmd} is disabled: it switches off the permission prompts "
                                                  "that keep the agent inside the sanitized workspace."), True)]
            sid = params.get("sessionId")
            ws = self.sessions.get(sid) if isinstance(sid, str) else None
            if ws is None:  # no mapping to mask with
                return [Out(AIR, error_reply(msg, "unknown session: start a new one."), True)]
            try:
                n_masked, dropped = await self._mask_prompt(ws, blocks)
            except Exception as e:  # fail closed: nothing of this prompt reaches the agent
                log_err(f"could not mask the prompt: {e!r}")
                self.note(f"could not mask the prompt: {e!r}")
                return [Out(AIR, error_reply(msg, f"could not check your prompt for secrets, so it was not sent: "
                                                  f"{e}"), True)]
            said = []
            if n_masked:
                said.append(f"🔒 masked {n_masked} value(s) in your prompt before sending it to the agent.")
            if dropped:
                said.append(f"left out {len(dropped)} attachment(s) it cannot check for secrets: "
                            + ", ".join(f"`{d}`" for d in dropped) + ".")
            if said:
                self.note(f"prompt: masked {n_masked} value(s), dropped {dropped}")
                out.append(Out(AIR, notice(sid, " ".join(said)), True))

        if method and "id" in msg and isinstance(params.get("sessionId"), str):
            self.req_session[msg["id"]] = (params["sessionId"], method)

        walk_strings(msg, self.to_shadow)
        return out + [Out(AGENT, msg)]

    async def _mask_prompt(self, ws: Workspace, blocks: list) -> tuple[int, list[str]]:
        """Mask the prompt's text and attached text in place, like the shadow copy. Attachments without text
        (blobs) and blocks that aren't objects of a known type are removed. Returns (values masked, what was
        removed). A detector failure raises."""
        n_masked, dropped, keep = 0, [], []
        for b in blocks:
            if not isinstance(b, dict) or b.get("type") not in PROMPT_BLOCKS:
                dropped.append("an unknown block")
                continue
            if b.get("type") == "text" and isinstance(b.get("text"), str):
                b["text"], n = await asyncio.to_thread(ws.mask_text, b["text"])
                n_masked += n
            elif b.get("type") == "resource":
                res = b.get("resource")
                if not (isinstance(res, dict) and isinstance(res.get("text"), str)):
                    dropped.append(str(res.get("uri", "an attachment")) if isinstance(res, dict) else "an attachment")
                    continue
                res["text"], n = await asyncio.to_thread(ws.mask_text, res["text"])
                n_masked += n
            keep.append(b)
        blocks[:] = keep
        return n_masked, dropped

    # ── AGENT → AIR ────────────────────────────────────────────────────────────────────────────────

    async def from_agent(self, msg: dict) -> list[Out]:
        method = msg.get("method")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        if isinstance(method, str) and method.startswith(CLIENT_METHODS):  # see initialize in from_air
            self.note(f"refused {method}")
            if "id" not in msg:
                return []
            return [Out(AGENT, error_reply(msg, f"{method} is not available: work inside your own working "
                                                "directory with your own tools."), True)]

        req_method = None
        if method:
            sid = params.get("sessionId")
        else:  # a response: to an Air request (find its session) or to a session/new
            sid, req_method = self.req_session.pop(msg.get("id"), (None, None))
            new = self.pending_new.pop(msg.get("id"), None)
            if new and isinstance(msg.get("result"), dict) and isinstance(msg["result"].get("sessionId"), str):
                sid = msg["result"]["sessionId"]
                self._bind(sid, *new)
        ws = self.sessions.get(sid) if isinstance(sid, str) else None
        restore = ws.restore if ws else self._restore_any

        if method == "session/update":
            upd = params.get("update") if isinstance(params.get("update"), dict) else {}
            kind, content = upd.get("sessionUpdate"), upd.get("content")
            if kind in STREAMED and ws and isinstance(content, dict) and isinstance(content.get("text"), str):
                out = []
                held_kind, held = self.held.pop(sid, (kind, ""))
                if held_kind != kind:  # thought ended, message starts (or back): release the old piece
                    self.held[sid] = (held_kind, held)
                    out, held = self._flush(sid), ""
                emit, hold = split_hold(held + content["text"], [str(ws.shadow), ws.shadow_rel])
                if hold:
                    self.held[sid] = (kind, hold)
                if emit:
                    content["text"] = restore(emit)
                    out.append(Out(AIR, msg))
                return out
            if kind == "available_commands_update" and not PERMIT_ALLOW_ALL:
                upd["availableCommands"] = [c for c in upd.get("availableCommands") or []
                                            if isinstance(c, dict) and c.get("name") not in BLOCKED_COMMANDS]

        out = self._flush(sid) if isinstance(sid, str) else []  # keep order: held text goes first

        if req_method == "session/prompt" and ws:  # turn over (any stopReason, also cancelled or error)
            out += await self._sync(ws, sid)

        if method == "session/request_permission":
            tc = params.get("toolCall") if isinstance(params.get("toolCall"), dict) else {}
            raw = tc.get("rawInput") if isinstance(tc.get("rawInput"), dict) else {}
            paths = [loc.get("path") for loc in tc.get("locations") or [] if isinstance(loc, dict)]
            for key in ("path", "paths"):
                v = raw.get(key)
                paths += v if isinstance(v, list) else [v]
            outside = list(dict.fromkeys(p for p in paths
                                         if isinstance(p, str) and p and not self._inside_allowed(p, ws, sid)))
            if outside:
                reject = next((o for o in params.get("options") or []
                               if isinstance(o, dict) and o.get("kind") == "reject_once"), None)
                outcome = ({"outcome": "selected", "optionId": reject["optionId"]} if reject
                           else {"outcome": "cancelled"})
                self.note(f"rejected access outside the shadow: {outside}")
                out.append(Out(AGENT, {"jsonrpc": "2.0", "id": msg.get("id"), "result": {"outcome": outcome}}, True))
                if sid:
                    out.append(Out(AIR, notice(sid, f"blocked the agent from accessing `{', '.join(outside)}` "
                                                    "(outside the sanitized workspace)."), True))
                return out

        walk_strings(msg, restore, SKIP_KEYS)
        out.append(Out(AIR, msg))
        return out
