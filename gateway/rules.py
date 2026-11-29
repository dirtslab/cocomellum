"""Per-project user rules: values the user marked as secret, and values marked as not a secret.

Written by the IDE plugin (through gateway/ide_bridge.py), read by both gateways, so a mark made in the
editor reaches the agent without a restart: gateway-live applies it to the next request, gateway-acp to its
shadow copy at the end of the current turn (notes/ide-plugin.md, "Rules semantics").

    $MPG_CACHE/rules/<name>-<sha256(realpath)[:10]>.json    dir 0700, file 0600, outside the repo

    {"version": 1, "project": "/real/path",
     "secrets": ["raw value", ...],                                   # masked at every occurrence
     "not_secrets": [{"sha256": "<hex>", "hint": "abc…, 24 chars"}]}  # detector spans with this text are dropped

The tag is the same as shadow.Workspace's and live_vault.VaultSet's. User secrets are stored raw (the gateway
must find them, the vault keeps raw values at the same protection level); allowlisted values only as a hash
and a short hint. A missing file means no rules: apply() then only merges the detector spans. A file that
can't be read as version 1 (bad JSON, a list that isn't one, a secret validate_secret rejects) raises
ValueError, so the gateways fail closed instead of sending marked secrets unmasked.

Marks are by value, not by location. The latest action wins: marking a value as secret removes it from the
allowlist and the other way round. Any value can be allowlisted, even one in a known token format: the user
can override everything.

MPG_CACHE is read at call time (not import time), so tests and tools can point it elsewhere.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import threading
from contextlib import contextmanager
from pathlib import Path

VERSION = 1
MIN_SECRET_LEN = 4  # same as live_vault.MIN_KNOWN_LEN: shorter values would mask half the file
PLACEHOLDER_LIKE = re.compile(r"<SECRET_\d+>|<GATEWAY_SECRET>")


# --- naming --------------------------------------------------------------------------------------------

def cache_dir() -> Path:
    return Path(os.environ.get("MPG_CACHE") or Path.home() / ".cache/mpg")


def project_tag(project_root) -> str:
    """<name>-<sha256(realpath)[:10]>, the same tag shadow.Workspace and live_vault.VaultSet use."""
    real = os.path.realpath(project_root)
    return f"{Path(real).name or 'root'}-{hashlib.sha256(real.encode()).hexdigest()[:10]}"


def rules_path(project_root) -> Path:
    return cache_dir() / "rules" / f"{project_tag(project_root)}.json"


def sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()


def hint(value: str) -> str:
    """A short reminder that never contains the whole value: 'abc…, 24 chars' (or only '5 chars')."""
    n = len(value)
    return f"{value[:3]}…, {n} chars" if n >= 8 else f"{n} chars"


def validate_secret(value: str) -> None:
    """Raise ValueError when a value can't be a user secret (the shadow contract and the vault's limits)."""
    if not isinstance(value, str) or not value or not value.strip():
        raise ValueError("the value is empty")
    if "\n" in value or "\r" in value:
        raise ValueError("the value spans several lines; a secret must fit on one line")
    if len(value) < MIN_SECRET_LEN:
        raise ValueError(f"the value is shorter than {MIN_SECRET_LEN} characters")
    if PLACEHOLDER_LIKE.search(value):
        raise ValueError("the value looks like a gateway placeholder (<SECRET_N>)")


def merge(spans) -> list[tuple[int, int]]:
    """Sort and union overlapping or touching spans."""
    out: list[list[int]] = []
    for s, e in sorted(spans):
        if out and s <= out[-1][1]:
            out[-1][1] = max(out[-1][1], e)
        else:
            out.append([s, e])
    return [(s, e) for s, e in out]


_LINE_BREAK = re.compile(r"\r\n|\r|\n")


def split_lines(text: str, spans) -> list[tuple[int, int]]:
    """Each span cut into its non-empty pieces between line breaks (\\n, \\r\\n, \\r). The shadow copy and the
    bridge both do this before applying the rules, so a multi-line detector span is masked (and shown, and
    allowlisted) line by line, the same way in both."""
    out = []
    for s, e in spans:
        v = text[s:e]
        if "\n" not in v and "\r" not in v:
            out.append((s, e))
            continue
        last = s
        for m in _LINE_BREAK.finditer(v):
            if s + m.start() > last:
                out.append((last, s + m.start()))
            last = s + m.end()
        if e > last:
            out.append((last, e))
    return out


def occurrences(text: str, value: str) -> list[tuple[int, int]]:
    """Every occurrence of value in text, overlapping ones included."""
    out, n = [], len(value)
    if not n:
        return out
    i = text.find(value)
    while i >= 0:
        out.append((i, i + n))
        i = text.find(value, i + 1)
    return out


# --- file I/O ------------------------------------------------------------------------------------------

def private_dir(p: Path) -> Path:
    p.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(p, 0o700)
    return p


def write_private(path: Path, data: bytes) -> None:
    """Atomic write, mode 0600 from the start (the file holds raw secret values). Shared by shadow.py and
    the live gateway."""
    private_dir(path.parent)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _signature(path: Path):
    try:
        st = path.stat()
    except FileNotFoundError:
        return None
    return st.st_mtime_ns, st.st_size, st.st_ino


def _parse(raw: str, path: Path) -> tuple[list[str], dict[str, str]]:
    # Fail closed: ignoring the file, or part of it, would send the user's marked secrets unmasked.
    try:
        data = json.loads(raw)
    except ValueError as e:
        raise ValueError(f"rules file {path} is unreadable: {e}") from e
    if not isinstance(data, dict):
        raise ValueError(f"rules file {path} is unreadable: not a JSON object")
    if data.get("version", VERSION) != VERSION:
        raise ValueError(f"rules file {path} has version {data.get('version')!r}; this gateway reads {VERSION}")
    for key in ("secrets", "not_secrets"):
        if not isinstance(data.get(key) or [], list):
            raise ValueError(f"rules file {path} is unreadable: {key!r} is not a list")
    secrets, seen = [], set()
    for i, v in enumerate(data.get("secrets") or []):
        try:
            validate_secret(v)
        except ValueError as e:  # the message never contains the value
            raise ValueError(f"rules file {path} is unreadable: secret #{i + 1}: {e}") from e
        if v not in seen:
            seen.add(v)
            secrets.append(v)
    not_secrets = {}
    for item in data.get("not_secrets") or []:
        if isinstance(item, dict) and isinstance(item.get("sha256"), str):
            not_secrets[item["sha256"].lower()] = str(item.get("hint") or "")
    return secrets, not_secrets


class Rules:
    """The rules of one project. Use Rules.for_project(root): one shared, thread-safe instance per rules file
    that re-reads the file whenever it changed on disk (one stat per access), so a mark made in the IDE is
    picked up by a running gateway. Writes are read-modify-write under an flock, safe across processes."""

    _instances: dict[str, "Rules"] = {}
    _instances_lock = threading.Lock()

    def __init__(self, project_root, path: Path | None = None):
        self.project = os.path.realpath(project_root)
        self.path = Path(path) if path else rules_path(self.project)
        self._lock = threading.RLock()
        self._sig = None
        self._secrets: list[str] = []
        self._not_secrets: dict[str, str] = {}
        self.generation = 0  # bumped whenever the rules change (load or write); callers can cache on it

    @classmethod
    def for_project(cls, project_root) -> "Rules":
        path = rules_path(project_root)
        key = str(path)
        with cls._instances_lock:
            inst = cls._instances.get(key)
            if inst is None:
                inst = cls._instances[key] = cls(project_root, path)
        return inst

    # --- reading ---

    def refresh(self) -> None:
        """Reload when the file's (mtime_ns, size, inode) changed. Missing file = no rules."""
        with self._lock:
            sig = _signature(self.path)
            if sig == self._sig:
                return
            if sig is None:
                secrets, not_secrets = [], {}
            else:
                try:
                    raw = self.path.read_text(encoding="utf-8")
                except FileNotFoundError:
                    raw, sig = None, None
                secrets, not_secrets = _parse(raw, self.path) if raw is not None else ([], {})
            changed = (secrets, not_secrets) != (self._secrets, self._not_secrets)
            self._sig, self._secrets, self._not_secrets = sig, secrets, not_secrets
            if changed:
                self.generation += 1

    @property
    def secrets(self) -> list[str]:
        with self._lock:
            self.refresh()
            return list(self._secrets)

    @property
    def not_secrets(self) -> dict[str, str]:
        with self._lock:
            self.refresh()
            return dict(self._not_secrets)

    def snapshot(self) -> tuple[list[str], dict[str, str]]:
        """(secrets, not_secrets) read consistently with one refresh."""
        with self._lock:
            self.refresh()
            return list(self._secrets), dict(self._not_secrets)

    def is_allowlisted(self, value: str) -> bool:
        with self._lock:
            self.refresh()
            return bool(self._not_secrets) and sha(value) in self._not_secrets

    def empty(self) -> bool:
        with self._lock:
            self.refresh()
            return not self._secrets and not self._not_secrets

    # --- writing ---

    @contextmanager
    def _edit(self):
        """Read the file fresh under an exclusive flock, let the caller change the lists, write it back."""
        with self._lock:
            private_dir(self.path.parent)
            lock_path = self.path.with_name(self.path.name + ".lock")
            fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                try:
                    raw = self.path.read_text(encoding="utf-8")
                except FileNotFoundError:
                    raw = None
                secrets, not_secrets = _parse(raw, self.path) if raw is not None else ([], {})
                state = {"secrets": secrets, "not_secrets": not_secrets, "dirty": False}
                yield state
                if state["dirty"]:
                    data = {"version": VERSION, "project": self.project, "secrets": state["secrets"],
                            "not_secrets": [{"sha256": h, "hint": t} for h, t in state["not_secrets"].items()]}
                    # ensure_ascii: lone surrogates (undecodable bytes in a file) survive the round trip
                    write_private(self.path, (json.dumps(data, indent=1) + "\n").encode("ascii"))
                self._sig = None  # re-read on the next access (picks up our write and anyone else's)
                self.refresh()
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)

    def add_secret(self, value: str) -> None:
        """Mask value at every occurrence. Removes it from the allowlist (the latest action wins)."""
        validate_secret(value)
        h = sha(value)
        with self._edit() as st:
            if value not in st["secrets"]:
                st["secrets"].append(value)
                st["dirty"] = True
            if st["not_secrets"].pop(h, None) is not None:
                st["dirty"] = True

    def add_not_secret(self, value: str) -> None:
        """Never mask spans with exactly this text, whatever the detector says. Any non-empty value is
        accepted, known token formats included. Removes it from the user secrets (the latest action wins)."""
        if not isinstance(value, str) or not value:
            raise ValueError("the value is empty")
        h = sha(value)
        with self._edit() as st:
            if value in st["secrets"]:
                st["secrets"].remove(value)
                st["dirty"] = True
            if h not in st["not_secrets"]:
                st["not_secrets"][h] = hint(value)
                st["dirty"] = True

    def remove(self, value: str | None = None, sha256: str | None = None) -> bool:
        """Forget a value (by value or by its sha256) in either list. True if anything was removed."""
        if value is None and not sha256:
            raise ValueError("give a value or a sha256")
        h = sha(value) if value is not None else sha256.lower()
        removed = False
        with self._edit() as st:
            keep = [v for v in st["secrets"] if v != value and sha(v) != h]
            if len(keep) != len(st["secrets"]):
                st["secrets"], removed = keep, True
            if st["not_secrets"].pop(h, None) is not None:
                removed = True
            st["dirty"] = removed
        return removed

    # --- applying ---

    def secret_occurrences(self, text: str) -> list[tuple[int, int]]:
        """Every occurrence of every user secret (overlapping ones too), merged."""
        secrets, _ = self.snapshot()
        return merge(sp for v in secrets for sp in occurrences(text, v))

    def classify(self, text: str, spans) -> list[tuple[int, int, str]]:
        """Unmerged (start, end, source) with source "detector" or "user": the detector spans that survive
        the allowlist, plus every occurrence of every user secret (longest secrets first)."""
        secrets, not_secrets = self.snapshot()
        secret_set = set(secrets)
        out = []
        for s, e in spans:
            v = text[s:e]
            if not_secrets and v not in secret_set and sha(v) in not_secrets:
                continue
            out.append((s, e, "detector"))
        for v in sorted(secrets, key=len, reverse=True):
            out.extend((s, e, "user") for s, e in occurrences(text, v))
        return out

    def apply(self, text: str, spans) -> list[tuple[int, int]]:
        """Detector spans → the spans to mask: (1) drop each span whose exact text is allowlisted, (2) add
        every occurrence of every user secret, (3) union-merge. No rules: only the merge."""
        return merge((s, e) for s, e, _ in self.classify(text, spans))
