"""Optional answer cache for development: MELLUM_CACHE=<dir> stores each answer under the hash of its prompt.

Re-running the same sample after a rule change then only pays for questions that actually changed.
Leave MELLUM_CACHE unset in the submitted image (scoring runs once anyway).
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path


class AnswerCache:
    def __init__(self, directory: str | None):
        self.dir = Path(directory) if directory else None
        if self.dir:
            self.dir.mkdir(parents=True, exist_ok=True)

    @classmethod
    def from_env(cls) -> "AnswerCache":
        return cls(os.environ.get("MELLUM_CACHE"))

    def _path(self, model: str, prompt: str) -> Path:
        h = hashlib.sha256((model + "\n" + prompt).encode("utf-8", "surrogateescape")).hexdigest()
        return self.dir / f"{h}.txt"

    def get(self, model: str, prompt: str) -> str | None:
        if not self.dir:
            return None
        p = self._path(model, prompt)
        return p.read_text(encoding="utf-8") if p.exists() else None

    def put(self, model: str, prompt: str, answer: str):
        if self.dir and answer:
            self._path(model, prompt).write_text(answer, encoding="utf-8")
