"""Sanitized shadow copy of a workspace (steps 2 and 5 of notes/air-integration-checklist.md).

    real repo  ──copy + sanitize──▶  ~/.cache/mpg/shadow/<name>-<hash>/   (agent works here)
                                     ~/.cache/mpg/maps/<name>-<hash>.json (placeholder → value, never shown to the agent)
    real repo  ◀──restore + sync───  shadow copy, at the end of every turn (only what the agent changed)

Same contract as starter/gateway.py sanitize: inline replacement, never across a newline, one value one
placeholder. The mapping is kept across rebuilds so placeholder numbers stay stable for resumed sessions.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "starter"))
import detectors  # noqa: E402

CACHE = Path(os.environ.get("MPG_CACHE", Path.home() / ".cache/mpg"))
DETECTOR = os.environ.get("MPG_DETECTOR", "regex")  # any key of starter/detectors.REGISTRY

# Not copied: VCS internals (history holds old secrets we can't sanitize), dependency and tool caches,
# IDE state. The agent never sees these, and the sync in step 5 must leave them alone.
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".idea", ".gradle",
             ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox"}
MAX_BYTES = 5_000_000

PLACEHOLDER = re.compile(r"<SECRET_(\d+)>")


def _private_dir(p: Path) -> Path:
    p.mkdir(parents=True, exist_ok=True, mode=0o700)
    return p


def _h(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _atomic_write(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.mpg-tmp")
    tmp.write_bytes(data)
    os.chmod(tmp, mode & 0o7777)
    os.replace(tmp, path)


def _merge(spans):
    out = []
    for s, e in sorted(spans):
        if out and s <= out[-1][1]:
            out[-1][1] = max(out[-1][1], e)
        else:
            out.append([s, e])
    return out


class Workspace:
    def __init__(self, cwd: str):
        self.given = cwd.rstrip("/") or "/"
        self.real = Path(os.path.realpath(cwd))
        tag = f"{self.real.name or 'root'}-{hashlib.sha256(str(self.real).encode()).hexdigest()[:10]}"
        self.shadow = CACHE / "shadow" / tag
        self.map_path = CACHE / "maps" / f"{tag}.json"
        self.built = False
        self.stats: dict = {}
        self._mapping: dict[str, str] | None = None
        # rel path → (hash of the shadow file as we last wrote/synced it, hash of the real file at that time)
        self.snapshot: dict[str, tuple[str, str]] = {}
        # Shadow → real path, without the leading "/": also covers git diffs ("a/home/...") and, because
        # "/" + shadow_rel → "/" + real_rel, the absolute form. Restored to the path as Air spelled it
        # (possibly through a symlink), so Air resolves it inside its project.
        self.shadow_rel = str(self.shadow).lstrip("/")
        self.real_rel = self.given.lstrip("/")

    def load_mapping(self) -> dict[str, str]:
        try:
            return json.loads(self.map_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}

    @property
    def mapping(self) -> dict[str, str]:
        if self._mapping is None:
            self._mapping = self.load_mapping()
        return self._mapping

    def restore_paths(self, s: str) -> str:
        return s.replace(self.shadow_rel, self.real_rel) if self.shadow_rel in s else s

    def restore(self, s: str) -> str:
        """Shadow paths → real paths, placeholders → real values. Unknown placeholders stay as they are."""
        s = self.restore_paths(s)
        if "<SECRET_" in s:
            m = self.mapping
            s = PLACEHOLDER.sub(lambda x: m.get(x.group(0), x.group(0)), s)
        return s

    def _files(self):
        """Yield (rel, path) for every regular file to copy; count what is skipped."""
        skipped = {"links": 0, "large": 0}
        for root, dirs, names in os.walk(self.real, followlinks=False):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not os.path.islink(os.path.join(root, d))]
            for n in names:
                p = Path(root, n)
                if p.is_symlink():
                    skipped["links"] += 1
                elif not p.is_file():
                    continue
                elif p.stat().st_size > MAX_BYTES:
                    skipped["large"] += 1
                else:
                    yield str(p.relative_to(self.real)), p
        self.stats["skipped"] = skipped

    def build(self) -> dict:
        """(Re)create the shadow copy from the real repo. Blocking; run it in a thread."""
        if not self.real.is_dir():
            raise FileNotFoundError(f"workspace {self.given} does not exist")
        if CACHE.resolve().is_relative_to(self.real):
            raise ValueError(f"workspace {self.real} contains the gateway cache {CACHE}; open a project folder")
        t0 = time.monotonic()
        mapping = self.load_mapping()
        value_to_ph = {v: k for k, v in mapping.items()}
        next_n = max((int(PLACEHOLDER.fullmatch(k).group(1)) for k in mapping if PLACEHOLDER.fullmatch(k)),
                     default=0) + 1

        paths = dict(self._files())
        raw = {rel: p.read_bytes() for rel, p in paths.items()}
        files = {rel: b.decode("utf-8", errors="surrogateescape") for rel, b in raw.items()}
        spans = detectors.REGISTRY[DETECTOR](self.real, files)
        snapshot = {}

        tmp = _private_dir(self.shadow.parent) / (self.shadow.name + ".tmp")
        shutil.rmtree(tmp, ignore_errors=True)
        occurrences, masked_files = 0, 0
        for rel, text in files.items():
            pieces, last = [], 0
            for s, e in _merge(spans.get(rel, [])):
                value = text[s:e]
                if not value or "\n" in value:
                    continue  # keep line structure intact
                if value not in value_to_ph:
                    ph = f"<SECRET_{next_n}>"
                    next_n += 1
                    value_to_ph[value], mapping[ph] = ph, value
                pieces += [text[last:s], value_to_ph[value]]
                last = e
                occurrences += 1
            masked_files += bool(pieces)
            pieces.append(text[last:])
            out = tmp / rel
            out.parent.mkdir(parents=True, exist_ok=True)
            data = "".join(pieces).encode("utf-8", errors="surrogateescape")
            out.write_bytes(data)
            shutil.copymode(paths[rel], out)
            snapshot[rel] = (_h(data), _h(raw[rel]))

        _private_dir(self.map_path.parent)
        fd = os.open(self.map_path.with_suffix(".tmp"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape") as f:
            json.dump(mapping, f, indent=1, ensure_ascii=False)
        os.replace(self.map_path.with_suffix(".tmp"), self.map_path)

        shutil.rmtree(self.shadow, ignore_errors=True)
        os.replace(tmp, self.shadow)
        self._mapping = mapping
        self.snapshot = snapshot
        self.built = True
        self.stats.update(files=len(files), masked_files=masked_files, occurrences=occurrences,
                          values=len(mapping), detector=DETECTOR, seconds=round(time.monotonic() - t0, 2))
        return self.stats

    def sync(self) -> dict:
        """Write what the agent changed in the shadow copy back to the real repo, restored. Blocking.

        A file is skipped (and reported) rather than written when that could lose data or write a broken
        file: the real file changed since the snapshot, a new shadow file would overwrite a real file that
        was never in the copy, or the content has a placeholder we can't restore.
        """
        report = {"edited": [], "created": [], "deleted": [], "skipped": []}
        seen = set()
        for root, dirs, names in os.walk(self.shadow, followlinks=False):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not os.path.islink(os.path.join(root, d))]
            for n in names:
                sp = Path(root, n)
                rel = str(sp.relative_to(self.shadow))
                seen.add(rel)
                if n.endswith(".mpg-tmp"):
                    continue
                if sp.is_symlink() or not sp.is_file():
                    report["skipped"].append((rel, "not a regular file"))
                    continue
                data = sp.read_bytes()
                h = _h(data)
                old = self.snapshot.get(rel)
                if old and old[0] == h:
                    continue  # unchanged
                rp = self.real / rel
                if rp.is_symlink() or (rp.exists() and not rp.is_file()):
                    report["skipped"].append((rel, "the real path is not a regular file"))
                    continue
                current = rp.read_bytes() if rp.is_file() else None
                if old is None and current is not None:
                    report["skipped"].append((rel, "exists in the real repo but was not in the shadow copy"))
                    continue
                if old is not None and (current is None or _h(current) != old[1]):
                    report["skipped"].append((rel, "changed in the real repo during the turn"))
                    continue
                text = data.decode("utf-8", errors="surrogateescape")
                found = PLACEHOLDER.findall(text)
                unknown = sorted({f"<SECRET_{n}>" for n in found} - set(self.mapping))
                if unknown:
                    report["skipped"].append((rel, f"unknown placeholder {', '.join(unknown[:3])}"))
                    continue
                if text.count("<SECRET_") != len(found):
                    report["skipped"].append((rel, "a damaged placeholder (<SECRET_ without number or >)"))
                    continue
                restored = self.restore(text).encode("utf-8", errors="surrogateescape")
                if restored != current:
                    mode = rp.stat().st_mode if current is not None else sp.stat().st_mode
                    _atomic_write(rp, restored, mode)
                    report["created" if old is None else "edited"].append(rel)
                self.snapshot[rel] = (h, _h(restored))

        for rel in sorted(set(self.snapshot) - seen):
            rp = self.real / rel
            if not rp.is_file() or rp.is_symlink():
                del self.snapshot[rel]  # already gone from the real repo too
                continue
            if _h(rp.read_bytes()) != self.snapshot[rel][1]:
                report["skipped"].append((rel, "deleted by the agent but changed in the real repo"))
                continue
            rp.unlink()
            del self.snapshot[rel]
            report["deleted"].append(rel)
            # drop directories the deletion emptied, unless they still exist in the shadow copy
            d = rp.parent
            while d != self.real and not (self.shadow / d.relative_to(self.real)).exists():
                try:
                    d.rmdir()
                except OSError:
                    break
                d = d.parent
        return report
