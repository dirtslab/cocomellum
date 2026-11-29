"""Bridge between the Co-Co Mellum IntelliJ plugin and the gateway's detector and rules (notes/ide-plugin.md).

One long-lived child process of the IDE, JSON lines over stdio: one request per line on stdin, one response
per line on stdout, matched by "id". stdout carries nothing else: main() keeps the real stdout for the protocol
and points fd 1 / sys.stdout at stderr before it imports the detector, so a stray print (from the detector at
import time or while scanning, say) goes to stderr.

    {"id":1,"op":"hello"}
    {"id":2,"op":"scan","project":"/abs/project","path":"rel/or/abs","text":"..."}
        → {"spans":[{"start":s,"end":e,"source":"detector"|"user"|"known"[,"parts":[...]]}],"rules_path":"..."}
          offsets in UTF-16 code units (what IntelliJ counts), allowlisted values already removed
    {"id":3,"op":"mark_secret","project":P,"value":V}
    {"id":4,"op":"mark_not_secret","project":P,"value":V}
    {"id":5,"op":"unmark","project":P,"value":V}   or   {..., "sha256":H}   → {"removed":bool}
    {"id":6,"op":"list_rules","project":P}         → hints and ids only, never raw values
    any failure → {"id":<id or null>,"ok":false,"error":"..."}; the loop goes on. EOF → exit 0.

Sources: "user" = a value the user marked as secret, "detector" = the detector (MPG_DETECTOR, default pre_mellum)
found it, "known" = a value the gateways already masked for this project (shadow map or live vault), found
again here (a value that is itself placeholder text, like "<SECRET_3>", is not a secret: skipped). Overlapping
or touching spans are merged (the gateways mask their union with one placeholder); the merged span takes the
strongest source (user > detector > known). A merged span made of several pieces also lists
them as "parts" ({"start","end","source"}, same offsets): the values the rules know. Not a Secret or Unmark on a
merged highlight acts on its parts, since the union text itself matches no rule and no detector span.

Env: MPG_DETECTOR (any name in gateway/detector_registry.py), MPG_CACHE, and for the Mellum2 detectors (pre_mellum,
mellum) their own settings (MELLUM_KEY, never echoed; MELLUM_URL, MELLUM_MODEL, MELLUM_THREADS, MELLUM_RETRIES,
GATEWAY_BUDGET_S, MELLUM_CACHE). pre_mellum without MELLUM_KEY asks nothing and masks everything it is unsure of.
A scan is of one file, so pre_mellum sees only that file (the gateways see the whole repo: docs, propagation).
"""

from __future__ import annotations

import bisect
import io
import json
import os
import re
import sys
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "starter"))
sys.path.insert(1, str(HERE))
import rules  # noqa: E402

detectors = None  # imported by main() once stdout is safe: the detector may print at import time

PROTOCOL = 1
PREFERENCE = {"user": 3, "detector": 2, "known": 1}
ASTRAL = re.compile("[\U00010000-\U0010FFFF]")
PLACEHOLDER = re.compile(r"<SECRET_\d+>")


# --- offsets -------------------------------------------------------------------------------------------

def utf16_converter(text: str):
    """Code-point index → UTF-16 code-unit index. Astral characters are 2 units, everything else 1 (a lone
    surrogate is 1 unit in Java too)."""
    astral = [m.start() for m in ASTRAL.finditer(text)]
    if not astral:
        return lambda i: i
    return lambda i: i + bisect.bisect_left(astral, i)


# --- spans ---------------------------------------------------------------------------------------------

def _split_lines(text: str, s: int, e: int):
    """A span never contains a line break: one piece per non-empty line."""
    yield from rules.split_lines(text, [(s, e)])


def merge_sources(spans) -> list[tuple[int, int, str, list[tuple[int, int, str]]]]:
    """Union overlapping or touching spans; the merged span keeps the strongest source. Each result is
    (start, end, source, parts): parts are the distinct input spans it is made of (strongest source per
    range), empty when a single piece covers the whole span."""
    out: list[list] = []
    for s, e, src in sorted(spans):
        if out and s <= out[-1][1]:
            last = out[-1]
            last[1] = max(last[1], e)
            if PREFERENCE[src] > PREFERENCE[last[2]]:
                last[2] = src
            last[3].append((s, e, src))
        else:
            out.append([s, e, src, [(s, e, src)]])
    result = []
    for s, e, src, pieces in out:
        best: dict[tuple[int, int], str] = {}
        for ps, pe, psrc in pieces:
            if (ps, pe) not in best or PREFERENCE[psrc] > PREFERENCE[best[(ps, pe)]]:
                best[(ps, pe)] = psrc
        parts = [] if list(best) == [(s, e)] else [(ps, pe, best[(ps, pe)]) for ps, pe in sorted(best)]
        result.append((s, e, src, parts))
    return result


def _rel_path(project: str, path: str) -> str:
    p = Path(path)
    if not p.is_absolute():
        rel = os.path.normpath(path)
        return rel if not rel.startswith("..") else p.name
    for base, target in ((Path(project), p), (Path(os.path.realpath(project)), Path(os.path.realpath(path)))):
        try:
            return str(target.relative_to(base))
        except ValueError:
            pass
    return p.name


# --- values the gateways already learned ---------------------------------------------------------------

_known_cache: dict[str, tuple[object, list[str]]] = {}


def _read_values(path: Path) -> list[str]:
    """String values of a {placeholder: value} JSON file (shadow map or live vault), cached on mtime/size.
    Missing or unreadable file → no values."""
    try:
        st = path.stat()
        sig = (st.st_mtime_ns, st.st_size, st.st_ino)
    except OSError:
        _known_cache.pop(str(path), None)
        return []
    hit = _known_cache.get(str(path))
    if hit and hit[0] == sig:
        return hit[1]
    try:
        # surrogateescape like shadow._save_mapping writes it: one non-UTF-8 value must not hide the others
        data = json.loads(path.read_text(encoding="utf-8", errors="surrogateescape"))
        values = [v for v in data.values() if isinstance(v, str)] if isinstance(data, dict) else []
    except (OSError, ValueError):
        values = []
    _known_cache[str(path)] = (sig, values)
    return values


def known_values(project: str) -> set[str]:
    """Values the gateways masked for this project: shadow map ($MPG_CACHE/maps/<tag>.json, shadow.Workspace)
    and live vault ($MPG_CACHE/live/vaults/<tag>.json, live_vault.VaultSet.for_root). Same tag as the rules.
    A value that is itself placeholder text is left out: the shadow map keeps literal "<SECRET_N>" text found in
    real files under a placeholder of its own, only so that restore gives it back."""
    cache, tag = rules.cache_dir(), rules.project_tag(project)
    values = set(_read_values(cache / "maps" / f"{tag}.json")) | set(_read_values(cache / "live" / "vaults" / f"{tag}.json"))
    return {v for v in values if not PLACEHOLDER.fullmatch(v)}


# --- ops -----------------------------------------------------------------------------------------------

def _detector_name() -> str:
    return os.environ.get("MPG_DETECTOR") or detectors.DEFAULT


def _project(req) -> str:
    p = req.get("project")
    if not isinstance(p, str) or not p:
        raise ValueError("missing \"project\"")
    return p


def _str(req, key) -> str:
    v = req.get(key)
    if not isinstance(v, str):
        raise ValueError(f"missing \"{key}\"")
    return v


def op_hello(req):
    return {"protocol": PROTOCOL, "detector": _detector_name(), "detectors": sorted(detectors.REGISTRY)}


def op_scan(req):
    project, path, text = _project(req), _str(req, "path"), _str(req, "text")
    name = _detector_name()
    detect = detectors.REGISTRY.get(name)
    if detect is None:
        raise ValueError(f"unknown detector {name!r} (choose from {', '.join(sorted(detectors.REGISTRY))})")
    rel = _rel_path(project, path)
    try:
        found = (detect(Path(project), {rel: text}) or {}).get(rel, [])
    except Exception as e:  # never fall back silently: the IDE must show that the scan failed
        raise RuntimeError(f"detector {name} failed: {type(e).__name__}: {e}") from e
    n = len(text)
    det = []
    for sp in found:
        s, e = int(sp[0]), int(sp[1])
        if 0 <= s < e <= n:
            det.append((s, e))

    r = rules.Rules.for_project(project)
    # Per line before the rules, like shadow.Workspace.build: a line piece is what the IDE shows and allowlists.
    spans = r.classify(text, rules.split_lines(text, det))
    secrets, not_secrets = r.snapshot()
    secret_set = set(secrets)
    for v in known_values(project):
        if len(v) >= rules.MIN_SECRET_LEN and v not in secret_set and rules.sha(v) not in not_secrets:
            spans.extend((s, e, "known") for s, e in rules.occurrences(text, v))

    pieces = [(ps, pe, src) for s, e, src in spans for ps, pe in _split_lines(text, s, e)]
    to16 = utf16_converter(text)
    out = []
    for s, e, src, parts in merge_sources(pieces):
        span = {"start": to16(s), "end": to16(e), "source": src}
        if parts:
            span["parts"] = [{"start": to16(ps), "end": to16(pe), "source": psrc} for ps, pe, psrc in parts]
        out.append(span)
    return {"spans": out, "rules_path": str(r.path)}


def op_mark_secret(req):
    rules.Rules.for_project(_project(req)).add_secret(_str(req, "value"))
    return {}


def op_mark_not_secret(req):
    rules.Rules.for_project(_project(req)).add_not_secret(_str(req, "value"))
    return {}


def op_unmark(req):
    r = rules.Rules.for_project(_project(req))
    value, h = req.get("value"), req.get("sha256")
    if isinstance(value, str):
        return {"removed": r.remove(value=value)}
    if isinstance(h, str) and h:
        return {"removed": r.remove(sha256=h)}
    raise ValueError("give \"value\" or \"sha256\"")


def op_list_rules(req):
    r = rules.Rules.for_project(_project(req))
    secrets, not_secrets = r.snapshot()
    return {"rules_path": str(r.path),
            "secrets": [{"id": rules.sha(v), "hint": rules.hint(v)} for v in secrets],
            "not_secrets": [{"id": h, "hint": t} for h, t in not_secrets.items()]}


OPS = {"hello": op_hello, "scan": op_scan, "mark_secret": op_mark_secret, "mark_not_secret": op_mark_not_secret,
       "unmark": op_unmark, "list_rules": op_list_rules}


def handle(line: str) -> dict:
    rid = None
    try:
        req = json.loads(line)
        if not isinstance(req, dict):
            raise ValueError("a request must be a JSON object")
        rid = req.get("id")
        op = OPS.get(req.get("op"))
        if op is None:
            raise ValueError(f"unknown op {req.get('op')!r}")
        return {"id": rid, "ok": True, **op(req)}
    except Exception as e:
        expected = isinstance(e, ValueError)  # bad request or refused value: no traceback needed
        detail = "" if expected else "\n" + traceback.format_exc()
        print(f"ide_bridge: request {rid!r} failed: {type(e).__name__}: {e}{detail}", file=sys.stderr)
        msg = str(e) if isinstance(e, (ValueError, RuntimeError)) else f"{type(e).__name__}: {e}"
        if isinstance(e, json.JSONDecodeError):
            msg = f"bad JSON: {e}"
        return {"id": rid, "ok": False, "error": msg or type(e).__name__}


def main() -> int:
    global detectors
    # Keep the real stdout for the protocol, then send fd 1 and sys.stdout to stderr: nothing else
    # (a print in a detector, a child process) can write into the protocol stream.
    sys.stdout.flush()
    proto_fd = os.dup(1)
    os.dup2(2, 1)
    out = io.TextIOWrapper(os.fdopen(proto_fd, "wb"), encoding="utf-8", newline="\n")
    sys.stdout = sys.stderr
    import detector_registry as detectors  # noqa: E402  only now: a print at import time must not reach the protocol stream
    stdin = io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8", errors="surrogateescape", newline="\n")
    while True:
        line = stdin.readline()
        if not line:
            return 0
        if not line.strip():
            continue
        resp = handle(line)
        # ensure_ascii: the stream stays pure ASCII, lone surrogates and all
        out.write(json.dumps(resp, separators=(",", ":")) + "\n")
        out.flush()


if __name__ == "__main__":
    sys.exit(main())
