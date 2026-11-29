#!/usr/bin/env python3
"""Print what Copilot's model actually received through gateway-live, read from the gateway's own logs.

    bin/model-view                  # newest gateway-live session: every model call, only what's new each call
    bin/model-view -f               # follow: print model calls live as they happen (good for demos)
    bin/model-view -n               # only what happens from now on: follow, skipping what is already logged
    bin/model-view --answers        # also print what the model answered (raw, placeholders and all)
    bin/model-view --full           # print each request in full instead of only what's new since the last one
    bin/model-view --system         # include Copilot's constant system prompt (instructions) and tool list
    bin/model-view --all            # also list non-model traffic (/auto, MCP, telemetry, ...)
    bin/model-view --list           # list the logged sessions
    bin/model-view LOG.jsonl        # a specific session log

The proxy saves every request body *after* masking (logs/live-bodies/<id>.req.json) and the raw upstream answer
(<id>.resp; for a WebSocket call, its answer messages as SSE data lines), so these files are exactly what crossed
the network. Real values never appear in them, only placeholders such as <SECRET_3>, which are highlighted. This
tool never reads the vault, so it can't print a real value either.

A model call is what the proxy's log marks as one (model_call). Log lines with an error, such as a request that
failed closed (not forwarded), are printed as warnings.

Each request resends the whole conversation, so by default only the items that are new since the previous model
call are printed.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "gateway"))
from rules import cache_dir  # noqa: E402

PH = re.compile(r"<SECRET_\d+>|<GATEWAY_SECRET>")


def log_dir() -> Path:
    if os.environ.get("MPG_LOGS"):
        return Path(os.environ["MPG_LOGS"])
    return cache_dir() / "logs"


def is_model_call(e: dict) -> bool:
    """The proxy's own flag: set on every forwarded model request (HTTP POST or WebSocket response.create).
    A WebSocket upgrade, a refused request or a close line never has it."""
    return bool(e.get("model_call"))


class Style:
    def __init__(self, on: bool):
        self.on = on

    def _c(self, code: str, s: str) -> str:
        return f"\033[{code}m{s}\033[0m" if self.on else s

    def head(self, s): return self._c("1;36", s)
    def role(self, s): return self._c("1", s)
    def dim(self, s): return self._c("2", s)
    def warn(self, s): return self._c("1;31", s)

    def ph(self, s: str) -> str:
        return PH.sub(lambda m: self._c("1;30;43", m.group(0)), s) if self.on else s


# --- turning request bodies into printable items ------------------------------------------------------------

def _text_of(content) -> str:
    """Text of a message content: a string, or a list of parts in any of the three API formats."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        out = []
        for p in content:
            if isinstance(p, str):
                out.append(p)
            elif isinstance(p, dict):
                t = p.get("type", "")
                if "text" in p and isinstance(p["text"], str):
                    out.append(p["text"])
                elif t in ("input_image", "image", "image_url"):
                    out.append("[image]")
                elif t == "tool_result":
                    out.append(_text_of(p.get("content")))
                else:
                    out.append(json.dumps(p, ensure_ascii=False))
        return "\n".join(out)
    return json.dumps(content, ensure_ascii=False)


def _args(raw) -> str:
    """Tool-call arguments: pretty-print JSON, show a shell command on its own."""
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return raw
    if isinstance(raw, dict) and isinstance(raw.get("command"), str):
        rest = {k: v for k, v in raw.items() if k != "command"}
        return "$ " + raw["command"] + (("\n" + json.dumps(rest, ensure_ascii=False)) if rest else "")
    return json.dumps(raw, ensure_ascii=False, indent=1)


def responses_item(it: dict) -> tuple[str, str]:
    t = it.get("type", "message" if "role" in it else "?")
    if t == "message":
        return it.get("role", "?"), _text_of(it.get("content"))
    if t == "function_call":
        return f"tool call: {it.get('name')}", _args(it.get("arguments"))
    if t == "custom_tool_call":
        return f"tool call: {it.get('name')}", str(it.get("input", ""))
    if t in ("function_call_output", "custom_tool_call_output"):
        return "tool result", _text_of(it.get("output"))
    if t == "reasoning":
        summary = _text_of(it.get("summary")) or _text_of(it.get("content"))
        return "reasoning", summary or "[encrypted: opaque to the gateway, passed through untouched]"
    return t, json.dumps(it, ensure_ascii=False)


def chat_item(m: dict) -> list[tuple[str, str]]:
    out = []
    role = m.get("role", "?")
    text = _text_of(m.get("content"))
    if role == "tool":
        out.append(("tool result", text))
    elif text:
        out.append((role, text))
    for tc in m.get("tool_calls") or []:
        fn = tc.get("function", {})
        out.append((f"tool call: {fn.get('name')}", _args(fn.get("arguments"))))
    return out


def anthropic_item(m: dict) -> list[tuple[str, str]]:
    role, content = m.get("role", "?"), m.get("content")
    if isinstance(content, str):
        return [(role, content)]
    out = []
    for b in content or []:
        t = b.get("type")
        if t == "text":
            out.append((role, b.get("text", "")))
        elif t == "tool_use":
            out.append((f"tool call: {b.get('name')}", _args(b.get("input"))))
        elif t == "tool_result":
            out.append(("tool result", _text_of(b.get("content"))))
        elif t in ("thinking", "redacted_thinking"):
            out.append(("thinking", b.get("thinking") or "[redacted]"))
        else:
            out.append((t or "?", json.dumps(b, ensure_ascii=False)))
    return out


def parse_request(body: dict) -> tuple[list[tuple[str, str]], list[tuple[str, str]], str]:
    """-> (system items, conversation items, model). Handles Responses (HTTP and WebSocket response.create),
    Chat Completions and Anthropic Messages."""
    if body.get("type") == "response.create":
        body = body.get("response", body)
    model = str(body.get("model", "?"))
    system: list[tuple[str, str]] = []
    convo: list[tuple[str, str]] = []
    if "input" in body:
        if body.get("instructions"):
            system.append(("instructions", str(body["instructions"])))
        inp = body["input"]
        items = [{"type": "message", "role": "user", "content": inp}] if isinstance(inp, str) else inp
        for it in items:
            role, text = responses_item(it)
            (system if role in ("system", "developer") else convo).append((role, text))
    elif "messages" in body:
        if body.get("system"):
            system.append(("system", _text_of(body["system"])))
        anthropic = "max_tokens" in body and "system" in body or any(
            isinstance(m.get("content"), list) and any(isinstance(b, dict) and b.get("type") in
                                                       ("tool_use", "tool_result") for b in m["content"])
            for m in body["messages"])
        for m in body["messages"]:
            for role, text in (anthropic_item(m) if anthropic else chat_item(m)):
                (system if role in ("system", "developer") else convo).append((role, text))
    else:
        convo.append(("body", json.dumps(body, ensure_ascii=False, indent=1)))
    if body.get("tools"):
        names = [t.get("name") or t.get("function", {}).get("name") or t.get("type") for t in body["tools"]]
        system.append(("tools", ", ".join(str(n) for n in names)))
    return system, convo, model


# --- the model's answer (raw upstream response: SSE or JSON) ------------------------------------------------

def parse_answer(raw: bytes) -> list[tuple[str, str]]:
    text = raw.decode("utf-8", errors="replace")
    if not text.lstrip().startswith(("event:", "data:", ":")):
        try:
            obj = json.loads(text)
        except ValueError:
            return [("answer", text[:2000])]
        if "output" in obj:
            return [responses_item(it) for it in obj["output"]]
        if "choices" in obj:
            return [x for c in obj["choices"] for x in chat_item(c.get("message", {}))]
        if "content" in obj:
            return anthropic_item({"role": "assistant", "content": obj["content"]})
        return [("answer", json.dumps(obj, ensure_ascii=False))]

    events = []
    for block in re.split(r"\r?\n\r?\n", text):
        data = "\n".join(l[5:].lstrip() for l in block.splitlines() if l.startswith("data:"))
        if not data or data == "[DONE]":
            continue
        try:
            events.append(json.loads(data))
        except ValueError:
            pass

    # Responses API: the completed event (or the done items) carries the full output.
    for e in events:
        if e.get("type") == "response.completed" or (isinstance(e.get("response"), dict)
                                                       and e["response"].get("status") == "completed"):
            return [responses_item(it) for it in e["response"].get("output", [])]
    done = [e["item"] for e in events if e.get("type") == "response.output_item.done" and "item" in e]
    if done:
        return [responses_item(it) for it in done]

    # Chat Completions stream.
    if any("choices" in e for e in events):
        content, tools = [], {}
        for e in events:
            for c in e.get("choices", []):
                d = c.get("delta", {})
                if d.get("content"):
                    content.append(d["content"])
                for tc in d.get("tool_calls") or []:
                    slot = tools.setdefault(tc.get("index", 0), {"name": "", "args": []})
                    fn = tc.get("function", {})
                    slot["name"] += fn.get("name") or ""
                    slot["args"].append(fn.get("arguments") or "")
        out = [("assistant", "".join(content))] if content else []
        out += [(f"tool call: {t['name']}", _args("".join(t["args"]))) for t in tools.values()]
        return out

    # Anthropic stream.
    blocks: dict[int, dict] = {}
    for e in events:
        if e.get("type") == "content_block_start":
            blocks[e["index"]] = {"block": e.get("content_block", {}), "parts": []}
        elif e.get("type") == "content_block_delta" and e.get("index") in blocks:
            d = e.get("delta", {})
            blocks[e["index"]]["parts"].append(d.get("text") or d.get("partial_json") or d.get("thinking") or "")
    out = []
    for b in blocks.values():
        kind, joined = b["block"].get("type"), "".join(b["parts"])
        if kind == "tool_use":
            out.append((f"tool call: {b['block'].get('name')}", _args(joined)))
        elif kind == "thinking":
            out.append(("thinking", joined))
        else:
            out.append(("assistant", joined))
    return out


# --- printing -----------------------------------------------------------------------------------------------

class Viewer:
    def __init__(self, args, style: Style):
        self.a, self.s = args, style
        self.bodies = log_dir() / "live-bodies"
        # Recent requests' conversation items. Each new request is compared with the one it shares the longest
        # prefix with (Copilot interleaves side calls, e.g. a small model rating the user's mood).
        self.prev: list[list] = []
        self.n = 0

    def clip(self, text: str) -> str:
        m = self.a.max_chars
        if m and len(text) > m:
            return text[:m] + self.s.dim(f"\n… [{len(text) - m} more chars, use --max-chars 0 for all]")
        return text

    def item(self, role: str, text: str) -> None:
        body = self.s.ph(self.clip(text.rstrip("\n")))
        print(self.s.role(f"  [{role}]"))
        for line in body.splitlines() or [""]:
            print("    " + line)

    def body(self, rid: str, suffix: str, wait: float) -> bytes | None:
        p = self.bodies / f"{rid}{suffix}"
        end = time.monotonic() + wait
        while True:
            try:
                return p.read_bytes()
            except OSError:
                if time.monotonic() >= end:
                    return None
                time.sleep(0.2)

    def entry(self, e: dict, wait: float = 0.0) -> None:
        kind, path = e.get("kind"), e.get("path", "")
        rid = e.get("id")  # opaque: the body files are named after it; close/fail lines have none
        when = time.strftime("%H:%M:%S", time.localtime(e.get("ts", 0)))
        if kind == "telemetry":
            if self.a.all:
                print(self.s.dim(f"── {when}  telemetry: answered locally, not forwarded ({e.get('items', '?')} items)"))
            return
        if not is_model_call(e):
            where = f"{e.get('method', kind)} {e.get('host', '')}{path}".strip()
            if e.get("error"):  # e.g. failed closed (502, not forwarded), a WebSocket closed by the proxy
                print(self.s.warn(f"── {when}  {where}  status {e.get('status', '-')}: {e['error']}"))
            elif self.a.all and kind in ("http", "ws"):
                ph = ", ".join(e.get("placeholders") or [])
                what = f"  {e['note']}" if e.get("note") else (f"  status {e.get('status', '-')}  masked "
                                                                 f"{e.get('masked', 0)}{(': ' + ph) if ph else ''}")
                print(self.s.dim(f"── {when}  {where}{what}"))
                raw = self.body(rid, ".req.json", wait) if rid and self.a.full else None
                if raw:
                    print(self.s.ph(self.clip(raw.decode("utf-8", errors="replace"))))
            return

        raw = self.body(rid, ".req.json", wait) if rid else None
        self.n += 1
        if raw is None:
            print(self.s.head(f"── model call #{self.n}  {when}  {path}") + self.s.warn("  (request body not saved;"
                  " MPG_LIVE_LOG_BODIES=0?)"))
            return
        try:
            req = json.loads(raw)
        except ValueError:
            print(self.s.warn(f"── model call #{self.n}: body is not JSON"))
            return
        system, convo, model = parse_request(req)
        ph = ", ".join(e.get("placeholders") or []) or "none"
        status = e.get("status")
        print()
        print(self.s.head(f"── model call #{self.n}  {when}  {path}  model={model}  status={status if status else '-'}"))
        print(self.s.dim(f"   masked {e.get('masked', 0)} occurrence(s); placeholders sent: ") + self.s.ph(ph))
        if e.get("error"):  # masked and saved, but the upstream failed
            print(self.s.warn(f"   error: {e['error']}"))

        if self.a.system:
            for role, text in system:
                self.item(role, text)
        same = 0
        if not self.a.full:
            for prev in self.prev:
                k = 0
                while k < min(len(prev), len(convo)) and prev[k] == convo[k]:
                    k += 1
                same = max(same, k)
        self.prev = [convo] + self.prev[:19]
        if same:
            print(self.s.dim(f"   … {same} earlier item(s) unchanged, not repeated (--full shows them)"))
        new = convo[same:]
        if not new:
            print(self.s.dim("   (no new conversation items)"))
        for role, text in new:
            self.item(role, text)

        if self.a.answers:
            resp = self.body(rid, ".resp", wait) if rid else None
            if resp:
                print(self.s.dim("   model answered (raw, before the gateway restores placeholders):"))
                for role, text in parse_answer(resp):
                    self.item(f"answer · {role}", text)
            else:
                print(self.s.dim("   (no answer saved for this call)"))


def sessions() -> list[Path]:
    return sorted(log_dir().glob("live-*.jsonl"), key=lambda p: p.stat().st_mtime)


def read_entries(path: Path, start: int = 0) -> tuple[list[dict], int]:
    with path.open("rb") as f:
        f.seek(start)
        data = f.read()
    end = data.rfind(b"\n") + 1  # only complete lines
    out = []
    for line in data[:end].splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            pass
    return out, start + end


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("log", nargs="?", type=Path, help="session log (default: newest live-*.jsonl)")
    ap.add_argument("-f", "--follow", action="store_true", help="keep running and print new model calls live")
    ap.add_argument("-n", "--new", action="store_true",
                    help="skip what is already logged and follow from now on (implies -f)")
    ap.add_argument("--answers", action="store_true", help="also print the model's raw answers")
    ap.add_argument("--full", action="store_true", help="print each request in full, not only what's new")
    ap.add_argument("--system", action="store_true", help="include the system prompt and tool list")
    ap.add_argument("--all", action="store_true", help="also list non-model traffic")
    ap.add_argument("--last", type=int, metavar="N", help="only the last N model calls of the session")
    ap.add_argument("--max-chars", type=int, default=3000, metavar="N",
                    help="cut each item after N characters (default 3000, 0 = no limit)")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--list", action="store_true", help="list logged gateway-live sessions and exit")
    a = ap.parse_args(argv)
    if a.new:
        a.follow = True
    style = Style(sys.stdout.isatty() and not a.no_color and not os.environ.get("NO_COLOR"))
    if a.follow and hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)  # live output even when piped (e.g. into tee)

    if a.list:
        for p in sessions():
            entries, _ = read_entries(p)
            calls = sum(1 for e in entries if is_model_call(e))
            errors = sum(1 for e in entries if e.get("error") and not is_model_call(e))
            print(f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(p.stat().st_mtime))}  {calls:4} model calls"
                  f"  {errors:3} errors  {p}")
        return 0

    path = a.log
    if path is None:
        found = sessions()
        if not found and not a.follow:
            print(f"no gateway-live logs in {log_dir()}", file=sys.stderr)
            return 1
        path = found[-1] if found else None

    v = Viewer(a, style)
    pos = 0
    if path:
        print(style.dim(f"session log: {path}"))
        entries, pos = read_entries(path)
        cut = None
        if a.new:
            cut = len(entries)
        elif a.last:
            calls = [i for i, e in enumerate(entries) if is_model_call(e)]
            if len(calls) > a.last:
                cut = calls[-a.last]
        if cut is not None:
            # prime the delta with the call just before the cut so the first shown call isn't printed in full
            prior = [e for e in entries[:cut] if is_model_call(e)]
            if prior and not a.full and prior[-1].get("id"):
                raw = v.body(prior[-1]["id"], ".req.json", 0)
                try:
                    v.prev = [parse_request(json.loads(raw))[1]] if raw else []
                except ValueError:
                    pass
            v.n = len(prior)
            entries = entries[cut:]
        for e in entries:
            v.entry(e)
    if not a.follow:
        if v.n == 0:
            print(style.dim("no model calls in this session yet"))
        return 0

    print(style.dim("following… (Ctrl+C to stop)"))
    try:
        while True:
            time.sleep(0.5)
            newest = (sessions() or [None])[-1]
            if a.log is None and newest and newest != path:
                path, pos = newest, 0  # the gateway was restarted: switch to the new session log
                v.prev.clear()
                print(style.dim(f"\nnew session log: {path}"))
            if not path or not path.exists():
                continue
            if path.stat().st_size < pos:
                pos = 0
            entries, pos = read_entries(path, pos)
            for e in entries:
                v.entry(e, wait=3.0)
            sys.stdout.flush()
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:  # e.g. piped into head
        sys.exit(0)
