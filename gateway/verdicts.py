"""Shared Mellum2 verdicts of one project, so the IDE plugin and both gateways agree on what is a secret.

    $MPG_CACHE/verdicts/<project tag>.json      (0600, same tag as the rules file, shadow map and live vault)
    {"version": 1, "project": "/abs/project",
     "verdicts": {"<sha256 of value>": {"secret": true|false, "by": "mellum"|"docs", "at": "2026-11-29T08:00:00Z"}}}

Only hashes, never values. Written by detector_registry's pre_mellum, whoever runs it first (a gateway's session
start, a live repo scan, or an IDE scan); read by all of them before asking Mellum2, so a value gets one verdict
per project and is paid for once.

- One value, one verdict: a stored verdict decides every ASK candidate with that value, in any file or context.
- First verdict wins. Exception: "docs" (the repo's docs call the host internal or public) outranks "mellum",
  since the docs are repo knowledge the IDE's one-file scan does not have. record() returns the verdicts in
  effect after the merge, so two processes asking at the same time still end up applying the same one.
- No answer (timeout, budget, no key) is never stored: the value is masked and asked again next time.
- The user's rules (Not a Secret / Mark as Secret) are applied after the detector and still win.
- Delete the file to have every value asked again. An unreadable file reads as empty: everything step 1 is
  unsure of is asked again or masked (fail closed), and the next write replaces it.

Multi-process safe like rules.py: read-modify-write under an flock, atomic rename, re-read when the file's
(mtime, size, inode) changed (one stat per access).
"""
from __future__ import annotations

import fcntl
import json
import os
import sys
import threading
import time
from pathlib import Path

from rules import cache_dir, project_tag, sha, write_private, private_dir

VERSION = 1
RANK = {"mellum": 1, "docs": 2}


def verdicts_path(project_root) -> Path:
    return cache_dir() / "verdicts" / f"{project_tag(project_root)}.json"


def _signature(path: Path):
    try:
        st = path.stat()
    except FileNotFoundError:
        return None
    return st.st_mtime_ns, st.st_size, st.st_ino


def _parse(raw: str | None, path: Path) -> dict[str, dict]:
    if raw is None:
        return {}
    try:
        data = json.loads(raw)
        if not isinstance(data, dict) or data.get("version") != VERSION or not isinstance(data.get("verdicts"), dict):
            raise ValueError("not a version-1 verdicts file")
    except ValueError as e:
        print(f"verdicts: {path} is unreadable ({e}); treating it as empty", file=sys.stderr)
        return {}
    return {h: v for h, v in data["verdicts"].items()
            if isinstance(h, str) and isinstance(v, dict) and isinstance(v.get("secret"), bool)}


class Verdicts:
    """Use Verdicts.for_project(root): one shared, thread-safe instance per file."""

    _instances: dict[str, "Verdicts"] = {}
    _instances_lock = threading.Lock()

    def __init__(self, project_root, path: Path | None = None):
        self.project = os.path.realpath(project_root)
        self.path = Path(path) if path else verdicts_path(self.project)
        self._lock = threading.RLock()
        self._sig = None
        self._data: dict[str, dict] = {}
        self._safe: frozenset[str] = frozenset()
        self.generation = 0  # bumped when the verdicts change; callers can cache on it

    @classmethod
    def for_project(cls, project_root) -> "Verdicts":
        path = verdicts_path(project_root)
        with cls._instances_lock:
            inst = cls._instances.get(str(path))
            if inst is None:
                inst = cls._instances[str(path)] = cls(project_root, path)
        return inst

    # --- reading ---

    def refresh(self) -> int:
        """Reload if the file changed; returns the generation."""
        with self._lock:
            sig = _signature(self.path)
            if sig != self._sig:
                try:
                    raw = self.path.read_text(encoding="utf-8") if sig else None
                except FileNotFoundError:
                    raw, sig = None, None
                self._set(_parse(raw, self.path), sig)
            return self.generation

    def _set(self, data: dict, sig) -> None:
        self._sig = sig
        if data != self._data:
            self._data = data
            self._safe = frozenset(h for h, v in data.items() if not v["secret"])
            self.generation += 1

    def get(self, value: str) -> bool | None:
        """True = secret, False = safe, None = no verdict yet."""
        with self._lock:
            self.refresh()
            v = self._data.get(sha(value))
            return None if v is None else v["secret"]

    def lookup(self, values) -> dict[str, bool]:
        """{value: secret?} for the values that have a verdict (one refresh for all)."""
        with self._lock:
            self.refresh()
            data = self._data
        out = {}
        for v in values:
            hit = data.get(sha(v))
            if hit is not None:
                out[v] = hit["secret"]
        return out

    def is_safe(self, value: str) -> bool:
        with self._lock:
            self.refresh()
            return bool(self._safe) and sha(value) in self._safe

    def safe_hashes(self) -> frozenset[str]:
        with self._lock:
            self.refresh()
            return self._safe

    def __len__(self) -> int:
        with self._lock:
            self.refresh()
            return len(self._data)

    # --- writing ---

    def record(self, found: dict[str, bool], by: str) -> dict[str, bool]:
        """Merge {value: secret?} decided by `by` ("mellum" or "docs") -> {value: secret?} in effect afterwards
        (an older verdict of the same or a higher rank is kept, see the module doc)."""
        found = {v: s for v, s in found.items() if v}
        if not found:
            return {}
        rank = RANK[by]
        at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with self._lock:
            private_dir(self.path.parent)
            fd = os.open(self.path.with_name(self.path.name + ".lock"), os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                try:
                    raw = self.path.read_text(encoding="utf-8")
                except FileNotFoundError:
                    raw = None
                data = _parse(raw, self.path)
                dirty, effective = False, {}
                for value, secret in found.items():
                    h = sha(value)
                    old = data.get(h)
                    if old is None or RANK.get(old.get("by"), 0) < rank:
                        if old is None or old["secret"] != secret or old.get("by") != by:
                            data[h] = {"secret": secret, "by": by, "at": at}
                            dirty = True
                    effective[value] = data[h]["secret"]
                if dirty:
                    out = {"version": VERSION, "project": self.project, "verdicts": data}
                    write_private(self.path, (json.dumps(out, indent=0, sort_keys=True) + "\n").encode("ascii"))
                self._set(data, _signature(self.path))
                return effective
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
