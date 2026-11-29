"""Sanitized shadow copy of a workspace (steps 2 and 5 of notes/air-integration-checklist.md).

    real repo  ──copy + sanitize──▶  ~/.cache/mpg/shadow/<name>-<hash>/   (agent works here)
                                     ~/.cache/mpg/maps/<name>-<hash>.json (placeholder → value, never shown to the agent)
    real repo  ◀──restore + sync───  shadow copy, at the end of every turn (only what the agent changed)

Same contract as starter/gateway.py sanitize: inline replacement, never across a newline, one value one
placeholder. The mapping is kept across rebuilds so placeholder numbers stay stable for resumed sessions.

Literal placeholder text already in a real file (a README showing "<SECRET_1>") gets a placeholder of its own
whose value is that literal text, so restoring gives the literal back instead of someone's secret. A mapping
value that itself looks like <SECRET_N> is such a literal, not a secret.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "starter"))
sys.path.insert(1, str(Path(__file__).resolve().parent))
import detector_registry as detectors  # noqa: E402  starter + preprocessing/semantic detectors
from rules import (MIN_SECRET_LEN, Rules, cache_dir, merge, occurrences, private_dir,  # noqa: E402
                   project_tag, sha, split_lines)  # the user's marks; no rules file = no-op

CACHE = cache_dir()
DETECTOR = os.environ.get("MPG_DETECTOR") or detectors.DEFAULT  # any key of detector_registry.REGISTRY

# Not copied: VCS internals (history holds old secrets we can't sanitize), dependency and tool caches,
# IDE state. The agent never sees these, and the sync in step 5 must leave them alone.
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".idea", ".gradle",
             ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox"}
MAX_BYTES = 5_000_000

PLACEHOLDER = re.compile(r"<SECRET_(\d+)>")
DAMAGED = re.compile(r"<SECRET_\d+(?![\d>])")  # a placeholder that lost its closing ">"


def _h(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _reason(e: OSError) -> str:
    return e.strerror or str(e)


def _atomic_write(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.mpg-tmp")
    try:
        tmp.write_bytes(data)
        os.chmod(tmp, mode & 0o7777)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)  # it holds restored real content: don't leave it in the repo
        raise


def _known_ok(value: str, allow) -> bool:
    """Can value be masked at every occurrence: long enough, on one line, not allowlisted by the user."""
    return (len(value) >= MIN_SECRET_LEN and bool(value.strip()) and "\n" not in value and "\r" not in value
            and not (allow and sha(value) in allow))


def _placeholder_for(value: str, mapping: dict[str, str], value_to_ph: dict[str, str]) -> str:
    """The value's placeholder. A new value gets a number not used yet; both dicts are updated."""
    ph = value_to_ph.get(value)
    if ph is None:
        n = len(mapping) + 1
        while f"<SECRET_{n}>" in mapping:
            n += 1
        ph = f"<SECRET_{n}>"
        value_to_ph[value], mapping[ph] = ph, value
    return ph


class Workspace:
    def __init__(self, cwd: str):
        self.given = cwd.rstrip("/") or "/"
        self.real = Path(os.path.realpath(cwd))
        tag = project_tag(self.real)
        self.shadow = CACHE / "shadow" / tag
        self.map_path = CACHE / "maps" / f"{tag}.json"
        self.built = False
        self.stats: dict = {}
        self._mapping: dict[str, str] | None = None
        # build(), sync() and mask_text() all change the mapping; one at a time, whatever thread calls them.
        self._lock = threading.RLock()
        # rel path → (hash of the shadow file as we last wrote/synced it, hash of the real file at that time)
        self.snapshot: dict[str, tuple[str, str]] = {}
        # Shadow → real path, without the leading "/": also covers git diffs ("a/home/...") and, because
        # "/" + shadow_rel → "/" + real_rel, the absolute form. Restored to the path as Air spelled it
        # (possibly through a symlink), so Air resolves it inside its project.
        self.shadow_rel = str(self.shadow).lstrip("/")
        self.real_rel = self.given.lstrip("/")
        # The user's marks (gateway/rules.py). _rules_gen is the rules generation the shadow copy reflects;
        # sync() re-applies the rules to the copy when it changed (a mark made in the IDE during a session).
        self.rules = Rules.for_project(self.real)
        self._rules_gen = 0
        self._allow_seen: set[str] = set()  # the allowlist the copy reflects: a value leaving it is masked again

    def load_mapping(self) -> dict[str, str]:
        try:
            # surrogateescape like _save_mapping writes it: a value with a non-UTF-8 byte must not lose the map
            return json.loads(self.map_path.read_text(encoding="utf-8", errors="surrogateescape"))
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

    def _read_files(self) -> tuple[dict[str, tuple[bytes, int]], dict[str, int]]:
        """{rel: (content, st_mode)} of every regular file to copy, and how many were skipped, by reason.
        Symlinks (to files or dirs) and files over MAX_BYTES are not copied; neither is what can't be read."""
        files: dict[str, tuple[bytes, int]] = {}
        skipped = {"links": 0, "large": 0, "unreadable": 0}

        def unlistable(_e: OSError) -> None:
            skipped["unreadable"] += 1

        for root, dirs, names in os.walk(self.real, onerror=unlistable, followlinks=False):
            links = [d for d in dirs if d not in SKIP_DIRS and os.path.islink(os.path.join(root, d))]
            skipped["links"] += len(links)
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS and d not in links]
            for n in names:
                p = Path(root, n)
                try:
                    if p.is_symlink():
                        skipped["links"] += 1
                        continue
                    st = p.stat()
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    if st.st_size > MAX_BYTES:
                        skipped["large"] += 1
                        continue
                    data = p.read_bytes()
                except OSError:
                    skipped["unreadable"] += 1
                    continue
                files[str(p.relative_to(self.real))] = (data, st.st_mode)
        return files, skipped

    def _mask_texts(self, texts: dict[str, str], mapping: dict[str, str],
                    free_text: bool = False) -> dict[str, tuple[str, list[str]]]:
        """{rel: (masked text, one placeholder per replaced span)}. Masked: the detector spans cut per line (a
        span never crosses a line break) minus allowlisted ones, the user's secrets, every occurrence of a value
        masked anywhere (in these texts or already in the mapping, minus allowlisted ones), and literal
        <SECRET_N> text. New values are added to mapping (not saved). A detector failure raises.
        Repo files get the full detector (pre_mellum: Mellum2 and the project's verdict file); free text (a
        prompt) gets the fast one, detector_registry.for_text."""
        if free_text:
            spans = detectors.for_text(DETECTOR, self.real)(self.real, texts)  # step 1 + verdict file
        else:
            spans = detectors.REGISTRY[DETECTOR](self.real, texts)
        _, allow = self.rules.snapshot()
        found = {rel: self.rules.apply(t, split_lines(t, spans.get(rel, []))) for rel, t in texts.items()}
        # A value masked anywhere is masked everywhere, like the live gateway: what the IDE plugin shows as "known".
        known = {v for v in mapping.values() if _known_ok(v, allow)}
        known.update(v for rel, t in texts.items() for s, e in found[rel] if _known_ok(v := t[s:e], allow))
        value_to_ph = {v: k for k, v in mapping.items()}
        out = {}
        for rel, text in texts.items():
            extra = [sp for v in known if v in text for sp in occurrences(text, v)]
            literal = [m.span() for m in PLACEHOLDER.finditer(text)]  # never "restored" into a real value
            pieces, used, last = [], [], 0
            for s, e in merge(found[rel] + extra + literal):
                value = text[s:e]
                if not value or "\n" in value:
                    continue  # keep line structure intact
                ph = _placeholder_for(value, mapping, value_to_ph)
                pieces += [text[last:s], ph]
                used.append(ph)
                last = e
            pieces.append(text[last:])
            out[rel] = ("".join(pieces), used)
        return out

    def mask_text(self, text: str) -> tuple[str, int]:
        """Mask free text (an ACP prompt or an attached resource) the way build() masks a file. New values get
        new placeholders and the mapping is saved before this returns. Returns (masked text, number of distinct
        values masked). A detector failure raises: the caller must not send the text."""
        if not text:
            return text, 0
        with self._lock:
            mapping = dict(self.mapping)  # kept only once saved: a failed save leaves no unsaved placeholder
            masked, used = self._mask_texts({"prompt": text}, mapping, free_text=True)["prompt"]
            if len(mapping) != len(self.mapping):
                self._save_mapping(mapping)
                self._mapping = mapping
            return masked, len(set(used))

    def build(self) -> dict:
        """(Re)create the shadow copy from the real repo. Blocking; run it in a thread."""
        if not self.real.is_dir():
            raise FileNotFoundError(f"workspace {self.given} does not exist")
        if CACHE.resolve().is_relative_to(self.real):
            raise ValueError(f"workspace {self.real} contains the gateway cache {CACHE}; open a project folder")
        with self._lock:
            return self._build()

    def _build(self) -> dict:
        t0 = time.monotonic()
        mapping = self.load_mapping()
        read, skipped = self._read_files()
        texts = {rel: data.decode("utf-8", errors="surrogateescape") for rel, (data, _) in read.items()}
        # Generation read before the rules are applied: a change during the build is re-applied by sync().
        self.rules.refresh()
        rules_gen = self.rules.generation
        _, allow = self.rules.snapshot()
        masked = self._mask_texts(texts, mapping)

        tmp = private_dir(self.shadow.parent) / (self.shadow.name + ".tmp")
        shutil.rmtree(tmp, ignore_errors=True)
        tmp.mkdir(mode=0o700)
        snapshot, n_occ, masked_files = {}, 0, 0
        for rel, (text, used) in masked.items():
            n_occ += len(used)
            masked_files += bool(used)
            out = tmp / rel
            out.parent.mkdir(parents=True, exist_ok=True)
            data = text.encode("utf-8", errors="surrogateescape")
            out.write_bytes(data)
            os.chmod(out, stat.S_IMODE(read[rel][1]))
            snapshot[rel] = (_h(data), _h(read[rel][0]))

        self._save_mapping(mapping)

        shutil.rmtree(self.shadow, ignore_errors=True)
        os.replace(tmp, self.shadow)
        self._mapping = mapping
        self.snapshot = snapshot
        self._rules_gen = rules_gen
        self._allow_seen = set(allow)
        self.built = True
        self.stats = {"skipped": skipped, "files": len(texts), "masked_files": masked_files, "occurrences": n_occ,
                      "values": len(mapping), "detector": DETECTOR, "seconds": round(time.monotonic() - t0, 2)}
        return self.stats

    def _through_symlink(self, rp: Path) -> bool:
        """Is a directory between the real repo and rp a symlink? Writing there would land outside the repo."""
        d = rp.parent
        while d != self.real:
            if d.is_symlink():
                return True
            d = d.parent
        return False

    def sync(self) -> dict:
        """Write what the agent changed in the shadow copy back to the real repo, restored. Blocking.

        A file is skipped (reported in "skipped" as (rel, reason)) rather than written when that could lose
        data or write a broken file: the real file changed since the snapshot, a new shadow file would overwrite
        a real file that was never in the copy, or the content has a placeholder we can't restore.

        Never raises for a single file or for the rules: a read/write/delete error, a real path that goes
        through a symlinked directory (it would leave the repo; the file is not touched), and a failure to apply
        rule changes to the copy are reported in "errors" as "<rel>: <reason>". Files written before an error
        stay written and listed.
        """
        with self._lock:
            report = {"edited": [], "created": [], "deleted": [], "skipped": [], "errors": []}
            seen = set()
            for root, dirs, names in os.walk(self.shadow, followlinks=False):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not os.path.islink(os.path.join(root, d))]
                for n in names:
                    sp = Path(root, n)
                    rel = str(sp.relative_to(self.shadow))
                    seen.add(rel)
                    if n.endswith(".mpg-tmp"):
                        continue
                    try:
                        self._sync_file(sp, rel, report)
                    except OSError as e:
                        report["errors"].append(f"{rel}: {_reason(e)}")

            for rel in sorted(set(self.snapshot) - seen):
                try:
                    self._sync_deletion(rel, report)
                except OSError as e:
                    report["errors"].append(f"{rel}: {_reason(e)}")
            try:
                self._apply_rule_changes()
            except Exception as e:  # a corrupt rules file or a detector failure; tried again at the next sync
                report["errors"].append(f"user rules: not applied to the shadow copy: {e}")
            return report

    def _sync_file(self, sp: Path, rel: str, report: dict) -> None:
        if sp.is_symlink() or not sp.is_file():
            report["skipped"].append((rel, "not a regular file"))
            return
        data = sp.read_bytes()
        h = _h(data)
        old = self.snapshot.get(rel)
        if old and old[0] == h:
            return  # unchanged
        rp = self.real / rel
        if self._through_symlink(rp):
            report["errors"].append(f"{rel}: path goes through a symlink")
            return
        if rp.is_symlink() or (rp.exists() and not rp.is_file()):
            report["skipped"].append((rel, "the real path is not a regular file"))
            return
        if old is None and rp.exists():
            report["skipped"].append((rel, "exists in the real repo but was not in the shadow copy"))
            return
        current = rp.read_bytes() if rp.is_file() else None
        if old is not None and (current is None or _h(current) != old[1]):
            report["skipped"].append((rel, "changed in the real repo during the turn"))
            return
        text = data.decode("utf-8", errors="surrogateescape")
        unknown = sorted({m.group(0) for m in PLACEHOLDER.finditer(text)} - set(self.mapping))
        if unknown:
            report["skipped"].append((rel, f"unknown placeholder {', '.join(unknown[:3])}"))
            return
        # Only a fragment the real file doesn't already contain can be a placeholder the agent broke.
        real_text = current.decode("utf-8", errors="surrogateescape") if current is not None else ""
        if len(DAMAGED.findall(text)) > len(DAMAGED.findall(real_text)):
            report["skipped"].append((rel, "a damaged placeholder (<SECRET_ and a number without the closing >)"))
            return
        restored = self.restore(text).encode("utf-8", errors="surrogateescape")
        if restored != current:
            mode = rp.stat().st_mode if current is not None else sp.stat().st_mode
            _atomic_write(rp, restored, mode)
            report["created" if old is None else "edited"].append(rel)
        self.snapshot[rel] = (h, _h(restored))

    def _sync_deletion(self, rel: str, report: dict) -> None:
        """The agent deleted rel from the shadow copy: delete the real file too, unless it changed meanwhile."""
        rp = self.real / rel
        if self._through_symlink(rp):
            report["errors"].append(f"{rel}: path goes through a symlink")
            return
        if rp.is_symlink() or not rp.is_file():
            del self.snapshot[rel]  # already gone from the real repo too
            return
        if _h(rp.read_bytes()) != self.snapshot[rel][1]:
            report["skipped"].append((rel, "deleted by the agent but changed in the real repo"))
            return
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

    def _save_mapping(self, mapping: dict[str, str]) -> None:
        private_dir(self.map_path.parent)
        fd = os.open(self.map_path.with_suffix(".tmp"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape") as f:
            json.dump(mapping, f, indent=1, ensure_ascii=False)
        os.replace(self.map_path.with_suffix(".tmp"), self.map_path)

    def _apply_rule_changes(self) -> int:
        """Bring the shadow copy up to date with rules that changed since it was built or last synced (a mark
        made in the IDE during the session), at the end of the turn. In every file of the snapshot (copied from
        the repo, or created by the agent and synced back): a value the user now marks as secret is replaced by
        its placeholder, a value taken off the allowlist is masked again (where the detector finds it, and at
        every occurrence, like build()), and a placeholder whose value is now allowlisted is replaced by the
        value. A snapshot file the agent changed but sync() could not write back (a conflict) gets the same
        treatment and keeps its snapshot, so the conflict is still reported. A file the agent created that
        sync() did not write back is left as the agent wrote it. The real repo is not touched; the mapping keeps
        every placeholder, so ones the agent already saw still restore. No rules change = no-op. A rules or
        detector failure raises before the copy is changed (sync() reports it), and the change is tried again
        at the next sync."""
        self.rules.refresh()
        gen = self.rules.generation
        if gen == self._rules_gen or not self.built:
            return 0
        secrets, allow = self.rules.snapshot()  # at least as new as gen
        allow_now = set(allow)
        texts: dict[str, tuple[bytes, str]] = {}
        for rel in list(self.snapshot):
            sp = self.shadow / rel
            try:
                if sp.is_symlink() or not sp.is_file():
                    continue
                data = sp.read_bytes()
            except OSError:
                continue
            texts[rel] = (data, data.decode("utf-8", errors="surrogateescape"))

        mapping = self.mapping
        to_mask = {v for v in secrets if v and "\n" not in v and "\r" not in v}  # line contract
        removed = self._allow_seen - allow_now
        if removed:  # no longer allowlisted: what build() would have masked is masked again
            to_mask.update(v for v in mapping.values() if sha(v) in removed and _known_ok(v, allow_now))
            found = detectors.REGISTRY[DETECTOR](self.real, {rel: t for rel, (_, t) in texts.items()})
            for rel, (_, t) in texts.items():
                to_mask.update(v for s, e in split_lines(t, found.get(rel, []))
                               if sha(v := t[s:e]) in removed and _known_ok(v, allow_now))
        value_to_ph = {v: k for k, v in mapping.items()}
        # A value holding literal <SECRET_N> text (the literal alone, or merged with a touching span) is never
        # put back as text: restore() would turn that literal into a real value.
        unmask = {ph for ph, v in mapping.items()
                  if allow_now and v not in to_mask and "\n" not in v and sha(v) in allow_now
                  and not PLACEHOLDER.search(v)}
        changed, map_size = 0, len(mapping)
        for rel, (data, text) in texts.items():
            shadow_h, real_h = self.snapshot[rel]
            in_sync = _h(data) == shadow_h  # False: an edit sync() skipped (conflict)
            if unmask and "<SECRET_" in text:
                text = PLACEHOLDER.sub(lambda x: mapping[x.group(0)] if x.group(0) in unmask else x.group(0), text)
            if to_mask:
                taken = [m.span() for m in PLACEHOLDER.finditer(text)]  # never match inside a placeholder
                found_spans = [(s, e) for v in to_mask if v in text for s, e in occurrences(text, v)
                               if not any(a < e and s < b for a, b in taken)]
                pieces, last = [], 0
                for s, e in merge(found_spans):
                    pieces += [text[last:s], _placeholder_for(text[s:e], mapping, value_to_ph)]
                    last = e
                pieces.append(text[last:])
                text = "".join(pieces)
            out = text.encode("utf-8", errors="surrogateescape")
            if out != data:
                if len(mapping) != map_size:  # saved before the copy shows a placeholder the map lacks
                    self._save_mapping(mapping)
                    map_size = len(mapping)
                sp = self.shadow / rel
                _atomic_write(sp, out, sp.stat().st_mode)
                if in_sync:  # a conflicting file keeps its old snapshot: sync() goes on reporting it
                    self.snapshot[rel] = (_h(out), real_h)
                changed += 1
        self._mapping = mapping
        self._rules_gen = gen
        self._allow_seen = allow_now
        self.stats["rules_files_updated"] = changed
        return changed
