"""Placeholder vault of the live gateway (notes/live-gateway.md, "Placeholders and the vault").

    Copilot request ──mask_json──▶ <SECRET_N> ──▶ model        (live_mitm, outbound)
    Copilot        ◀──restore────  <SECRET_N> ◀── model stream (live_stream, inbound)

One vault per project ($MPG_CACHE/live/vaults/<project>-<hash>.json, 0600), like the task's one mapping.json
per repo: numbering starts at <SECRET_1> in every project, and one value ↔ one placeholder within it. VaultSet
ties each request to its project through Copilot's session id. Values come from the in-place repo scan at
session start (scan_repo) and from the detector run on every request on the fly. The gateway's own secret
(the CA key) is mask-only: in memory, never numbered, replaced by MASK_ONLY_TOKEN.
Unlike the shadow gateway there is no line contract on the wire, so multi-line values are fine here.
Each project vault also applies the user's rules from the IDE plugin (gateway/rules.py): marked values are
masked everywhere, "not a secret" values are neither learned nor matched (old placeholders still restore).
Thread-safe: Copilot sends parallel requests and repo scans run in threads.
"""

from __future__ import annotations

import base64
import bisect
import hashlib
import json
import os
import re
import sys
import threading
import time
from collections import OrderedDict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "starter"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(1, str(Path(__file__).resolve().parent.parent / "gateway"))  # shared ACP/sandbox/shadow modules
import detector_registry as detectors  # noqa: E402  starter + preprocessing/semantic detectors
from rules import Rules, cache_dir, merge, project_tag, sha, write_private  # noqa: E402  (user marks, file I/O)
from shadow import MAX_BYTES, SKIP_DIRS  # noqa: E402

PLACEHOLDER = re.compile(r"<SECRET_(\d+)>")
# A trailing piece that could still grow into a placeholder: "<", "<SEC", "<SECRET_", "<SECRET_12"
# (same as acp_gateway.PLACEHOLDER_PREFIX).
PLACEHOLDER_PREFIX = re.compile(r"<(?:S(?:E(?:C(?:R(?:E(?:T(?:_\d*)?)?)?)?)?)?)?\Z")

MIN_KNOWN_LEN = 4  # shorter vault values are not matched as plain text (too many false hits)
# Not masked: protocol fields and opaque blobs the model API needs byte for byte.
MASK_SKIP = frozenset({"model", "type", "role", "id", "call_id", "item_id", "tool_call_id", "status",
                       "encrypted_content", "signature", "previous_response_id", "prompt_cache_key"})
RESTORE_SKIP = frozenset({"encrypted_content", "signature", "obfuscation", "id", "item_id", "call_id"})
# Values that are JSON source text (tool-call arguments): a value goes in JSON-escaped.
JSON_SOURCE_KEYS = frozenset({"arguments", "partial_json"})
# Copilot's own system prompt and tool schemas (~88 KB, the same in every request): the detector is not run
# on them, only known values and literal placeholders are masked there. Their text is Copilot's, not the
# user's, and the regex detector misreads it ("Co-authored-by: Copilot" made the word "Copilot" a secret of
# every project). The repo's instruction files that Copilot pastes in are covered by the repo scan.
SYSTEM_KEYS = frozenset({"instructions", "tools", "system"})       # top-level request keys
SYSTEM_ROLES = frozenset({"system", "developer"})                  # message roles in messages[] / input[]
MESSAGE_LIST_KEYS = frozenset({"messages", "input"})
# A whole string that is a base64 data URL and nothing else, under the keys the APIs put attachments in
# (images, input_file). An image/* one is left alone (the model needs it byte for byte). Any other one is
# decoded: UTF-8 text is masked like any text and encoded again; anything else is withheld (replaced by
# WITHHELD_DATA_URL), since it can't be checked. A data URL anywhere else (tool output starting with
# "data:…;base64,") is masked as text.
DATA_URL = re.compile(r"data:[^,;]{0,100}(?:;[^,;]{0,100})*;base64,[A-Za-z0-9+/]*={0,2}", re.I)
DATA_URL_KEYS = frozenset({"image_url", "url", "file_data"})
WITHHELD_TOKEN = "<WITHHELD_ATTACHMENT>"
WITHHELD_DATA_URL = "data:text/plain;base64," + base64.b64encode(
    f"{WITHHELD_TOKEN} The privacy gateway withheld this attachment: it is not text, so it could not be "
    "checked for secrets.".encode()).decode("ascii")
# One escape sequence in JSON string source: a span must not cut one (see _escape_tokens).
JSON_ESCAPE = re.compile(r'\\(?:u[0-9a-fA-F]{4}|["\\/bfnrt])')
DETECTOR_CACHE_SIZE = 256


def split_hold(text: str) -> tuple[str, str]:
    """(emit now, held back): the held part is the trailing piece that could still become a placeholder.
    Such a piece starts at the last "<" (a placeholder prefix holds no second "<")."""
    i = text.rfind("<")
    if i >= 0 and PLACEHOLDER_PREFIX.match(text, i):
        return text[:i], text[i:]
    return text, ""


def _json_escape(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)[1:-1]


def _escaped_forms(value: str) -> set[str]:
    """How a value looks inside JSON text: escaped (\\, \", \n, ...), and also with non-ASCII as \\uXXXX
    (ensure_ascii, as vault.json and many tools write it)."""
    return {_json_escape(value), json.dumps(value)[1:-1]}


def _system_parts(obj) -> frozenset:
    """ids of the parts of a request that are Copilot's own system prompt (see SYSTEM_KEYS)."""
    if not isinstance(obj, dict):
        return frozenset()
    # Containers only: str objects can be shared (interned), so top-level system strings are matched by
    # key in the walkers (SYSTEM_KEYS at the root), never by id.
    ids = {id(obj[k]) for k in SYSTEM_KEYS if isinstance(obj.get(k), (dict, list))}
    for k in MESSAGE_LIST_KEYS:
        if isinstance(obj.get(k), list):
            ids.update(id(m) for m in obj[k]
                       if isinstance(m, dict) and isinstance(m.get("role"), str) and m["role"] in SYSTEM_ROLES)
    return frozenset(ids)


def _data_url(key, o: str) -> tuple[str, str] | None:
    """(header, base64 payload) of a whole-string data URL under an attachment key, else None. The scheme
    is case-insensitive (DATA_URL is too), so "DATA:text/plain;base64,..." is not let through as text."""
    if key in DATA_URL_KEYS and o[:5].lower() == "data:" and DATA_URL.fullmatch(o) is not None:
        head, _, payload = o.partition(",")
        return head, payload
    return None


def _is_image(head: str) -> bool:
    return head[len("data:"):].split(";", 1)[0].strip().lower().startswith("image/")


def _data_url_text(payload: str) -> str | None:
    """The decoded payload if it is UTF-8 text, else None."""
    try:
        return base64.b64decode(payload, validate=True).decode("utf-8")
    except ValueError:  # bad base64 (binascii.Error) or not UTF-8 (UnicodeDecodeError)
        return None


def _skip_mask(key, o: str) -> bool:
    if key in MASK_SKIP:
        return True
    url = _data_url(key, o)
    return url is not None and _is_image(url[0])


def _escape_tokens(text: str) -> list[tuple[int, int]]:
    """Spans of the escape sequences in JSON string source, in order."""
    return [m.span() for m in JSON_ESCAPE.finditer(text)] if "\\" in text else []


def _widen(tokens: list[tuple[int, int]], s: int, e: int) -> tuple[int, int]:
    """(s, e) widened so it does not cut an escape sequence (tokens from _escape_tokens)."""
    i = bisect.bisect_left(tokens, (s,)) - 1  # the last token starting before s (tokens never overlap)
    if i >= 0 and s < tokens[i][1]:
        s = tokens[i][0]
    j = bisect.bisect_left(tokens, (e,)) - 1
    if j >= 0 and e < tokens[j][1]:
        e = tokens[j][1]
    return s, e


def _json_unescape(src: str) -> str | None:
    """The string that JSON string source src stands for; None if src is not the inside of one JSON string
    (it holds a bare quote or a control character: the span crosses a string boundary)."""
    try:
        return json.loads(f'"{src}"')
    except ValueError:
        return None


def _digest(value: str) -> str:
    """Short hash of a vault value, for the scan cache (which sits next to the vault, 0600, like it)."""
    return sha(value)[:16]


# What the model sees instead of a gateway secret (the CA key), and instead of JSON source that can't be
# restored as one value (see mask_text). Not a <SECRET_N>: never restored, never numbered.
MASK_ONLY_TOKEN = "<GATEWAY_SECRET>"


class Vault:
    def __init__(self, path: Path | None = None, detector: str | None = None, rules: Rules | None = None):
        detector = detector or os.environ.get("MPG_DETECTOR") or detectors.DEFAULT
        if detector == "mellum":
            # The starter's mellum asks Mellum2 per call, i.e. on every model request: use pre_mellum.
            raise ValueError("MPG_DETECTOR=mellum is not supported by the live gateway (use pre_mellum)")
        detectors.check(detector)
        self.detector = detector
        # Requests get the free-text detector (pre_mellum: step 1 plus the project's verdict file, no Mellum2
        # call per request); the repo scan gets the full one, which asks Mellum2 and records into that file.
        self._detect = detectors.for_text(detector, rules.project if rules is not None else None)
        self.path = Path(path) if path else cache_dir() / "live" / "vault.json"
        self._lock = threading.RLock()
        self._map: dict[str, str] = {}   # placeholder -> value
        self._rev: dict[str, str] = {}   # value -> placeholder
        self._next = 1
        self._mask_only_vals: set[str] = set()  # gateway secrets (CA key): in memory only, masked as MASK_ONLY_TOKEN
        self.generation = 0
        self._known_rx: dict[bool, tuple[re.Pattern | None, dict[str, str]]] = {}
        self._known_gen = -1
        self._mask_only_forms: set[str] = set()
        self._spans_cache: OrderedDict[str, list] = OrderedDict()
        # The project's user rules (gateway/rules.py), None for the no-project vault. Re-read when the file
        # changes (one stat per mask/learn call), so a mark made in the IDE applies to the next request.
        self.rules = rules
        self._rules_gen = 0
        self._allow: frozenset[str] = frozenset()  # sha256 of the values the user marked as not a secret
        self._load()
        self._sync_rules()

    # --- the mapping ---------------------------------------------------------------------------------

    def _load(self) -> None:
        try:
            raw = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return
        try:
            data = json.loads(raw)
            assert isinstance(data, dict)
        except (ValueError, AssertionError) as e:
            # Fail closed: starting with an empty vault would renumber values and break restores.
            raise ValueError(f"vault {self.path} is unreadable: {e}") from e
        for ph, value in data.items():
            m = PLACEHOLDER.fullmatch(ph)
            if not m or not isinstance(value, str):
                continue
            self._map[ph] = value
            self._rev.setdefault(value, ph)
            self._next = max(self._next, int(m.group(1)) + 1)
        self.generation = 1 if self._map else 0

    def _add(self, value: str) -> tuple[str, bool]:
        with self._lock:
            ph = self._rev.get(value)
            if ph is not None:
                return ph, False
            ph = f"<SECRET_{self._next}>"
            self._next += 1
            self._map[ph] = value
            self._rev[value] = ph
            self.generation += 1
            return ph, True

    def placeholder_for(self, value: str) -> str:
        ph, new = self._add(value)
        if new:
            self.save()
        return ph

    def add_values(self, values, restore: bool = True) -> int:
        """Add values (no-op for known ones); returns how many were new. Saves once. restore=False makes
        them mask-only: masked like any value, but their placeholders are never restored (the gateway CA
        key: no answer may ever write it into a tool call). It is a per-process flag, so set it again on
        every start."""
        new = 0
        with self._lock:
            for v in values:
                if not (isinstance(v, str) and v.strip()):
                    continue
                if not restore:
                    # Not numbered, not saved: the project's own secrets still start at <SECRET_1>, and there is
                    # no placeholder an answer could ever restore it from.
                    if v not in self._mask_only_vals:
                        self._mask_only_vals.add(v)
                        self.generation += 1
                        new += 1
                    continue
                ph, added = self._add(v)
                new += added
            if new:
                self.save()
        return new

    def mapping(self) -> dict[str, str]:
        with self._lock:
            return dict(self._map)

    def save(self) -> None:
        with self._lock:
            # ensure_ascii: values may hold lone surrogates; escaped they survive the round trip.
            data = json.dumps(self._map, indent=1, ensure_ascii=True).encode("ascii")
            write_private(self.path, data)

    # --- user rules ----------------------------------------------------------------------------------

    def _sync_rules(self) -> None:
        """Pick up a change of the rules file: the user's secrets become vault values (masked everywhere,
        restorable like any other), and the allowlist is reloaded. An allowlisted value is never learned and
        is left out of known-value matching; if it is already in the vault its placeholder stays in the map,
        so a <SECRET_N> the model already saw still restores. A corrupt rules file raises (fail closed)."""
        rules = self.rules
        if rules is None:
            return
        rules.refresh()
        gen = rules.generation
        if gen == self._rules_gen:
            return
        secrets, allow = rules.snapshot()  # at least as new as gen
        with self._lock:
            if gen == self._rules_gen:
                return
            self._allow = frozenset(allow)
            self.generation += 1  # rebuild the known-value alternation without the allowlisted values
            self.add_values(secrets)
            self._rules_gen = gen

    def _allowlisted(self, value: str) -> bool:
        """The user marked value as not a secret, as it is or in its JSON-escaped form: the vault also holds
        escaped forms (`a\\"b`, `caf\\u00e9`) found in JSON text, and they are the same value to the user."""
        allow = self._allow
        if not allow:
            return False
        if sha(value) in allow:
            return True
        if "\\" in value:
            try:
                raw = json.loads(f'"{value}"')
            except ValueError:
                return False
            return raw != value and sha(raw) in allow
        return False

    def _allow_fingerprint(self) -> str:
        """Identifies the allowlist for the scan cache ("" without one, like caches written before rules)."""
        allow = self._allow
        return hashlib.sha256("\n".join(sorted(allow)).encode()).hexdigest()[:16] if allow else ""

    # --- masking -------------------------------------------------------------------------------------

    def _detector_spans(self, text: str) -> list:
        """Detector spans, cached per text: the ~39 KB instructions and ~49 KB tool list repeat in every
        request. Only the detector result is cached; known values are matched fresh every time."""
        key = hashlib.sha256(text.encode("utf-8", errors="surrogatepass")).hexdigest()
        store = getattr(self._detect, "verdicts", None)  # None: no project, or a detector swapped in by a test
        if store is not None:  # a new verdict (an IDE scan, the other gateway) applies to the next request
            key = f"{store.refresh()}:{key}"
        with self._lock:
            hit = self._spans_cache.get(key)
            if hit is not None:
                self._spans_cache.move_to_end(key)
                return hit
        spans = list(self._detect(None, {"prompt.txt": text}).get("prompt.txt", []))
        with self._lock:
            self._spans_cache[key] = spans
            while len(self._spans_cache) > DETECTOR_CACHE_SIZE:
                self._spans_cache.popitem(last=False)
        return spans

    def _known(self, json_escape: bool) -> tuple[re.Pattern | None, dict[str, str]]:
        """One alternation over every known value (longest first), rebuilt when the vault grew, as a
        lookahead so overlapping occurrences of two values are all found (their union is masked).

        Plain text matches each value raw and also JSON-escaped, because text that is itself JSON shows up
        under any key (tool output of jq/sql/MCP, telemetry payloads, vault.json). An escaped form maps to
        itself, a value of its own, so restore gives back exactly the escaped text the model saw. JSON
        source text (tool-call arguments) matches the escaped forms and maps them to the raw value, since
        restore re-escapes there."""
        with self._lock:
            if self._known_gen != self.generation:
                self._known_rx = {}
                self._mask_only_forms = set()
                for value in self._mask_only_vals:
                    self._mask_only_forms.update([value, *_escaped_forms(value)])
                allowed = {v for v in self._rev if self._allowlisted(v)} if self._allow else set()
                for esc in (False, True):
                    forms: dict[str, str] = {}
                    for value in [*self._rev, *self._mask_only_vals]:
                        if len(value) < MIN_KNOWN_LEN:
                            continue
                        if value in allowed and value not in self._mask_only_vals:
                            continue  # the user marked it as not a secret: stop matching, keep restoring
                        if esc:
                            for f in sorted(_escaped_forms(value)):
                                forms.setdefault(f, value)
                        else:
                            for f in [value, *sorted(_escaped_forms(value))]:
                                forms.setdefault(f, f)
                    alts = sorted(forms, key=len, reverse=True)
                    rx = re.compile("(?=(" + "|".join(map(re.escape, alts)) + "))") if alts else None
                    self._known_rx[esc] = (rx, forms)
                self._known_gen = self.generation
            return self._known_rx[json_escape]

    def _learn(self, text: str, json_escape: bool = False) -> tuple[dict[tuple[int, int], str | None], bool]:
        """Detector findings of text, added to the vault: ({span: value}, any new value). In JSON source a
        span is widened to whole escape sequences and its value stored unescaped; the value is None when
        the span crosses a string boundary (mask_text then masks it as mask-only)."""
        values: dict[tuple[int, int], str | None] = {}
        new = False
        if not text:
            return values, new
        tokens = _escape_tokens(text) if json_escape else []
        for s, e in self._detector_spans(text):
            if json_escape:
                s, e = _widen(tokens, s, e)
                v = _json_unescape(text[s:e])
            else:
                v = text[s:e]
            # User allowlist, after the detector cache so a new mark applies at once. JSON source is checked
            # in both its escaped (as on the wire) and unescaped (as in the editor) form.
            if self._allow and (self._allowlisted(text[s:e]) or (v is not None and self._allowlisted(v))):
                continue
            if v is None:
                values[(s, e)] = None
            elif v.strip():
                # A finding inside a gateway secret (a PEM body line of the CA key) is part of it: mask-only.
                if not any(v in mo for mo in self._mask_only_vals):
                    new |= self._add(v)[1]
                values[(s, e)] = v
        return values, new

    def _maskable(self, obj, key=None, detect=True, system=frozenset(), depth=0):
        """(string, is JSON source, run the detector?) for every string mask_json would mask."""
        if id(obj) in system:
            detect = False
        if isinstance(obj, str):
            url = _data_url(key, obj)
            if url is not None:
                if not _is_image(url[0]):
                    text = _data_url_text(url[1])
                    if text is not None:
                        yield text, False, detect
            elif key not in MASK_SKIP:
                yield obj, key in JSON_SOURCE_KEYS, detect
        elif isinstance(obj, list):
            for v in obj:
                yield from self._maskable(v, key, detect, system, depth + 1)
        elif isinstance(obj, dict):
            root = key is None and system is not None and depth == 0
            for k, v in obj.items():
                yield from self._maskable(v, k, detect and not (root and k in SYSTEM_KEYS), system, depth + 1)

    def learn_json(self, obj) -> int:
        """Run the detector over every maskable string and add what it finds, masking nothing yet. The
        first pass of masking a whole request: a value the detector only recognises in a later string
        (KEY=value tool output) is then masked in the earlier ones (the user prompt) of the same request."""
        self._sync_rules()
        new = False
        for text, esc, detect in self._maskable(obj, system=_system_parts(obj)):
            if detect:
                new |= self._learn(text, esc)[1]
        if new:
            self.save()
        return int(new)

    def learn_text(self, text: str) -> int:
        self._sync_rules()
        new = self._learn(text)[1]
        if new:
            self.save()
        return int(new)

    def mask_text(self, text: str, json_escape: bool = False, detect: bool = True) -> tuple[str, list[str]]:
        """Replace secrets with placeholders. Returns (masked text, one placeholder per replaced span).

        Spans (overlaps merged): detector findings, every occurrence of a known vault value, and literal
        `<SECRET_N>` text already in the input (that becomes a value of its own, so restoring gives the
        literal back instead of someone's secret). With json_escape the text is JSON source: spans are
        widened to whole escape sequences, values are stored unescaped (restore escapes them again), known
        values match in their escaped form, and a span that crosses a string boundary is masked as
        MASK_ONLY_TOKEN (it can't come back as one JSON string value). Plain text matches known values raw
        and escaped (see _known).
        """
        if not text:
            return text, []
        self._sync_rules()
        # detect=False (Copilot's system prompt): only known values and literal placeholders.
        values, new = self._learn(text, json_escape) if detect else ({}, False)
        # Known values only after the detector's were added: a value found once is masked everywhere.
        rx, forms = self._known(json_escape)
        known: dict[tuple[int, int], str] = {}
        secret_spans = []  # spans of mask-only values: whatever union contains one is mask-only too
        if rx is not None:
            for m in rx.finditer(text):  # one match per start position, overlaps included
                known[m.span(1)] = forms[m.group(1)]
                if m.group(1) in self._mask_only_forms:
                    secret_spans.append(m.span(1))
        secret_spans += [sp for sp, v in values.items()
                         if v is not None and any(v in mo for mo in self._mask_only_vals)]
        spans = [*values, *known, *(m.span() for m in PLACEHOLDER.finditer(text))]
        if not spans:
            return text, []
        tokens = _escape_tokens(text) if json_escape else []
        if tokens:
            spans = [_widen(tokens, s, e) for s, e in spans]
        pieces, used, last = [], [], 0
        for s, e in merge(spans):
            if (s, e) in values:
                value = values[(s, e)]
            elif (s, e) in known:
                value = known[(s, e)]
            elif json_escape:  # a union of overlapping spans, or a literal placeholder
                value = _json_unescape(text[s:e])
            else:
                value = text[s:e]
            if value is not None and not value.strip():
                continue
            if value is None or value in self._mask_only_vals or any(a < e and s < b for a, b in secret_spans):
                pieces += [text[last:s], MASK_ONLY_TOKEN]
                used.append(MASK_ONLY_TOKEN)
                last = e
                continue
            ph, added = self._add(value)
            new |= added
            pieces += [text[last:s], ph]
            used.append(ph)
            last = e
        pieces.append(text[last:])
        if new:
            self.save()
        return "".join(pieces), used

    def mask_json(self, obj) -> tuple[object, list[str]]:
        """Mask every string in a JSON structure (returns a new structure). Protocol fields (MASK_SKIP)
        and base64 image data URLs are left alone, other attachment data URLs are masked inside (see
        DATA_URL); tool-call arguments are masked as JSON source.
        Two passes: the detector sees every string first (learn_json), then known values are masked
        everywhere, so a value found late in the request is not sent bare where it appeared earlier."""
        used: list[str] = []
        self.learn_json(obj)
        system = _system_parts(obj)

        def walk(o, key, detect=True):
            if id(o) in system:
                detect = False
            if isinstance(o, str):
                if _skip_mask(key, o):
                    return o
                url = _data_url(key, o)
                if url is not None:
                    return self._mask_data_url(o, *url, detect, used)
                masked, phs = self.mask_text(o, json_escape=key in JSON_SOURCE_KEYS, detect=detect)
                used.extend(phs)
                return masked
            if isinstance(o, list):
                return [walk(v, key, detect) for v in o]
            if isinstance(o, dict):
                return {k: walk(v, k, detect and not (o is obj and k in SYSTEM_KEYS)) for k, v in o.items()}
            return o

        return walk(obj, None), used

    def _mask_data_url(self, url: str, head: str, payload: str, detect: bool, used: list[str]) -> str:
        """A non-image attachment data URL: its UTF-8 text masked and encoded again, or, if it is not text,
        WITHHELD_DATA_URL (fail closed: it can't be checked for secrets)."""
        text = _data_url_text(payload)
        if text is None:
            mime = head[len("data:"):].split(";", 1)[0] or "untyped"
            print(f"[gateway-live] withheld a {mime} attachment: it is not text, so it can't be checked for "
                  "secrets", file=sys.stderr, flush=True)
            used.append(WITHHELD_TOKEN)
            return WITHHELD_DATA_URL
        masked, phs = self.mask_text(text, detect=detect)
        if not phs:
            return url
        used.extend(phs)
        return f"{head},{base64.b64encode(masked.encode()).decode('ascii')}"

    # --- restoring -----------------------------------------------------------------------------------

    def restore_text(self, text: str, json_escape: bool = False, allowed=None) -> str:
        """Known placeholders → values; unknown ones stay. json_escape: the text is JSON source, so the
        value goes in escaped. allowed: if given, only these placeholders are restored (the ones that went
        upstream on this connection), so a model or a prompt injection can't enumerate <SECRET_1..N> and
        have the proxy write other workspaces' secrets into a tool call. Mask-only values have no <SECRET_N>,
        so nothing restores them."""
        if "<SECRET_" not in text:
            return text
        m = self._map

        def sub(x):
            ph = x.group(0)
            v = m.get(ph)
            if v is None or (allowed is not None and ph not in allowed):
                return ph
            return _json_escape(v) if json_escape else v

        return PLACEHOLDER.sub(sub, text)

    def restore_json(self, obj, _key: str | None = None, allowed=None):
        """Restore every string in a JSON structure (returns a new structure)."""
        if isinstance(obj, str):
            if _key in RESTORE_SKIP:
                return obj
            return self.restore_text(obj, json_escape=_key in JSON_SOURCE_KEYS, allowed=allowed)
        if isinstance(obj, list):
            return [self.restore_json(v, _key, allowed) for v in obj]
        if isinstance(obj, dict):
            return {k: self.restore_json(v, k, allowed) for k, v in obj.items()}
        return obj

    # --- repo scan -----------------------------------------------------------------------------------

    def _scan_cache_path(self, real: Path) -> Path:
        return self.path.parent / f"scan-{project_tag(real)}.json"

    def scan_repo(self, root) -> dict:
        """Learn the secret values of a repo in place: read-only, nothing copied. Blocking; run it in a
        thread. Per-file cache keyed by (mtime_ns, size) holds placeholders only (values live in the
        vault), so a second session re-reads only changed files. The cache also keeps a short hash of each
        placeholder's value: a vault that was deleted and has since numbered other values reuses the same
        placeholder names, and an entry is only trusted while its placeholders still stand for its values.
        The gateway's own cache dir is never read, even when the project contains it."""
        t0 = time.monotonic()
        real = Path(os.path.realpath(root))
        if not real.is_dir():
            raise FileNotFoundError(f"workspace {root} does not exist")
        cache_path = self._scan_cache_path(real)
        if getattr(self._detect, "verdicts", None) is None and detectors.repo_level(self.detector):
            self._detect = detectors.for_text(self.detector, real)  # a vault opened without its project's rules
        self._sync_rules()  # user secrets join the vault; the allowlist filters the findings below
        allow_fp = self._allow_fingerprint()
        try:
            cache = json.loads(cache_path.read_text(encoding="utf-8"))
            if cache.get("detector") != self.detector or cache.get("allow", "") != allow_fp:
                cache = {}  # an allowlist change invalidates it: a value it held back must be found again
        except (OSError, ValueError):
            cache = {}
        old = cache.get("files", {}) if isinstance(cache.get("files"), dict) else {}
        old_digests = cache.get("values", {}) if isinstance(cache.get("values"), dict) else {}
        # The vaults, rules, CA key and logs: secrets of their own, and the CA key is mask-only.
        own_dirs = {os.path.realpath(self.path.parent), os.path.realpath(cache_dir())}

        skipped = {"links": 0, "large": 0, "binary": 0, "unreadable": 0}
        entries: dict[str, dict] = {}
        todo: list[tuple[str, Path, os.stat_result]] = []
        files = cached = 0
        trusted = {ph for ph, v in self.mapping().items() if old_digests.get(ph) == _digest(v)}
        for dirpath, dirs, names in os.walk(real, followlinks=False):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not os.path.islink(os.path.join(dirpath, d))
                       and os.path.realpath(os.path.join(dirpath, d)) not in own_dirs]
            for n in names:
                p = Path(dirpath, n)
                try:
                    st = p.lstat()
                except OSError:
                    skipped["unreadable"] += 1
                    continue
                if p.is_symlink():
                    skipped["links"] += 1
                    continue
                if not p.is_file():
                    continue
                if st.st_size > MAX_BYTES:
                    skipped["large"] += 1
                    continue
                files += 1
                rel = str(p.relative_to(real))
                e = old.get(rel)
                if (isinstance(e, dict) and e.get("m") == st.st_mtime_ns and e.get("s") == st.st_size
                        and all(ph in trusted for ph in e.get("p", []))):
                    entries[rel] = e
                    cached += 1
                    skipped["binary"] += bool(e.get("b"))
                    continue
                todo.append((rel, p, st))

        new_values = 0
        batch: dict[str, str] = {}
        # pre_mellum reads the repo as one (docs, propagation) with one Mellum2 budget: one call for all files.
        batch_max = float("inf") if detectors.repo_level(self.detector) else 200
        stats_of: dict[str, os.stat_result] = {}

        def run_batch():
            nonlocal new_values
            if not batch:
                return
            spans = detectors.REGISTRY[self.detector](real, batch)
            with self._lock:
                before = len(self._map)
                for rel, text in batch.items():
                    phs = []
                    for s, e in spans.get(rel, []):
                        v = text[s:e]
                        # Like _learn: a finding inside a gateway secret (the CA key) is never numbered.
                        if v.strip() and not self._allowlisted(v) and not any(v in mo for mo in self._mask_only_vals):
                            phs.append(self._add(v)[0])
                    st = stats_of[rel]
                    entries[rel] = {"m": st.st_mtime_ns, "s": st.st_size, "p": sorted(set(phs))}
                new_values += len(self._map) - before
            batch.clear()

        scanned = 0
        for rel, p, st in todo:
            try:
                data = p.read_bytes()
            except OSError:
                skipped["unreadable"] += 1
                continue
            scanned += 1
            if b"\0" in data:
                skipped["binary"] += 1
                entries[rel] = {"m": st.st_mtime_ns, "s": st.st_size, "p": [], "b": True}
                continue
            # "replace" like Node does when Copilot reads a non-UTF-8 file: the value then matches the wire.
            batch[rel] = data.decode("utf-8", errors="replace")
            stats_of[rel] = st
            if len(batch) >= batch_max:
                run_batch()
        run_batch()
        if new_values:
            self.save()
        meta = {"root": str(real), "detector": self.detector}
        if allow_fp:
            meta["allow"] = allow_fp
        found = {ph for e in entries.values() for ph in e.get("p", [])}
        mapping = self.mapping()
        digests = {ph: _digest(mapping[ph]) for ph in sorted(found) if ph in mapping}
        write_private(cache_path, json.dumps({**meta, "values": digests, "files": entries},
                                              ensure_ascii=True).encode("ascii"))
        values_found = len(found)
        return {"root": str(real), "files": files, "scanned": scanned,
                "cached": cached, "skipped": skipped, "values_found": values_found, "new_values": new_values,
                "seconds": round(time.monotonic() - t0, 2)}


class VaultSet:
    """One vault per project, like the task's one mapping.json per repo: numbering starts at <SECRET_1> in
    every project, and a value from project A is never masked, sent or restored in project B.

        $MPG_CACHE/live/vaults/<project>-<hash of real path>.json   (+ that project's scan cache)

    The proxy sees HTTP requests, not projects. Copilot's ACP sessionId is also its own session id, which
    it sends as `x-client-session-id` (model calls) or `x-interaction-id` (/auto routing), so
    sessionId → project → vault. resolve() order:
      1. a header id of a known session → that session's project
      2. exactly one project open in this gateway → that one (the usual case: Air starts one gateway
         process per project window)
      3. no project open yet (Copilot's startup calls) → the no-project vault
      4. several projects and no known id → None: the proxy fails closed instead of guessing
    """

    NO_PROJECT = "_no-project.json"

    def __init__(self, directory: Path | None = None, detector: str | None = None):
        self.dir = Path(directory) if directory else cache_dir() / "live" / "vaults"
        self._lock = threading.RLock()
        self._roots: dict[str, Vault] = {}       # real path → vault
        self._sessions: dict[str, str] = {}      # sessionId → real path
        self._mask_only: list[str] = []          # gateway secrets (CA key): masked in every vault, never restored
        self._fallback: Vault | None = None
        self.detector = self._open(self.dir / self.NO_PROJECT, detector).detector  # validates the detector early
        self._detector_name = detector

    def _open(self, path: Path, detector: str | None, rules: Rules | None = None) -> Vault:
        v = Vault(path, detector, rules)
        if self._mask_only:
            v.add_values(self._mask_only, restore=False)
        if path.name == self.NO_PROJECT:
            self._fallback = v
        return v

    def for_root(self, root) -> Vault:
        real = os.path.realpath(root)
        with self._lock:
            v = self._roots.get(real)
            if v is None:
                # The same tag as the project's rules file; the no-project vault has no rules.
                v = self._roots[real] = self._open(self.dir / f"{project_tag(real)}.json", self._detector_name,
                                                   Rules.for_project(real))
            return v

    def bind_session(self, session_id: str, root) -> Vault:
        v = self.for_root(root)
        with self._lock:
            self._sessions[session_id] = os.path.realpath(root)
        return v

    def add_mask_only(self, values) -> None:
        values = [v for v in values if isinstance(v, str) and v.strip()]
        with self._lock:
            self._mask_only += values
            for v in [self._fallback, *self._roots.values()]:
                if v is not None:
                    v.add_values(values, restore=False)

    def resolve(self, ids=()) -> Vault | None:
        with self._lock:
            for i in ids:
                root = self._sessions.get(i)
                if root:
                    return self._roots[root]
            if len(self._roots) == 1:
                return next(iter(self._roots.values()))
            if not self._roots:
                return self._fallback
            return None


class ScanGate:
    """Repo scans in flight. The proxy waits on it before masking a request, so the first model call of a
    session already knows the repo's secrets. The wait is counted from each scan's start, not from each
    request: once a slow scan has had its timeout, later requests go out at once (masked with what is
    known) instead of each waiting the full timeout again."""

    def __init__(self):
        self._cond = threading.Condition()
        self._running: dict[str, int] = {}
        self._started: dict[str, float] = {}

    def start(self, key: str) -> None:
        with self._cond:
            if key not in self._running:
                self._started[key] = time.monotonic()
            self._running[key] = self._running.get(key, 0) + 1

    def done(self, key: str) -> None:
        with self._cond:
            n = self._running.get(key, 0) - 1
            if n > 0:
                self._running[key] = n
            else:
                self._running.pop(key, None)
                self._started.pop(key, None)
            self._cond.notify_all()

    def wait(self, timeout: float) -> bool:
        """True if no scan is running (anymore); False if one still runs timeout seconds after it started
        (the newest running scan counts)."""
        with self._cond:
            while self._running:
                left = max(self._started[k] for k in self._running) + timeout - time.monotonic()
                if left <= 0:
                    return False
                self._cond.wait(left)
            return True
