"""Repo-level driver for step 1 (deterministic preprocessing).

candidates(files)      -> {rel: [Cand]}  all candidates with bucket + evidence (MASK / ASK / DROP)
detector 'pre'         -> masks MASK + ASK   (offline upper bound on recall: as if Mellum2 said SECRET to all)
detector 'pre_strict'  -> masks MASK only    (offline lower bound: as if Mellum2 said SAFE to all)

Step 2 (Mellum2) is not implemented here: it should take the ASK candidates from candidates() and decide.

Env:
  PRE_DUMP=<dir>   write <dir>/<repo>.candidates.json with every candidate and its evidence (for debugging)
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from . import rules as R
from .extract import BUCKET_RANK, Cand, scan_file

PROPAGATE_MIN_LEN = 8
PROPAGATE_REASONS = ("prefix:", "decoded:", "jwt", "url_password", "auth_header", "pem_private_key", "pii:",
                     "host:aws", "host:internal", "cookie_session", "charcodes", "strong_key", "weak_key",
                     "prose:", "conn_arg", "mellum:secret", "folded")


def _propagatable_ask(c: Cand) -> bool:
    """An uncertain value that looks like a password/token: its other occurrences become ASK too, so they join
    the same Mellum2 question (grouping is by value) and share its answer. 'the same password `x` works on ...'"""
    v = c.value
    if c.bucket != "ASK" or len(v) < PROPAGATE_MIN_LEN or v.isdigit() or re.search(r"[\s(){};,<>]", v):
        return False
    if any(r.startswith(("host:", "ip:", "pii:")) for r in c.reasons):
        return False
    if R.looks_password(v) or R.looks_random(v):
        return True          # password-likeness wins over name-like shapes ('fuchs.slotted.wolke')
    return False


def _propagatable(c: Cand) -> bool:
    v = c.value
    if c.bucket != "MASK" or len(v) < PROPAGATE_MIN_LEN or v.isdigit() or re.search(r"[\s(){};,<>]", v):
        return False
    if not any(r.startswith(PROPAGATE_REASONS) for r in c.reasons):
        return False
    if R.name_like(v) or R.identifier_shaped(v):
        return False
    if any(r.startswith("host:") for r in c.reasons):
        return v.count(".") >= 2
    return R.looks_random(v) or any(r.startswith(("pii:", "prefix:", "decoded:", "jwt", "url_password", "pem"))
                                    for r in c.reasons) or (R.looks_password(v) and len(v) >= 10)


def _resolve(cands: list[Cand]) -> list[Cand]:
    """One candidate per exact span (highest bucket wins, reasons merged).

    Only identical (start, end) spans are merged. Overlapping or nested spans are all kept; gateway.merge()
    joins them before masking, and DROP spans never reach the masker.
    """
    best: dict[tuple[int, int], Cand] = {}
    for c in cands:
        k = (c.start, c.end)
        if k not in best or BUCKET_RANK[c.bucket] > BUCKET_RANK[best[k].bucket]:
            if k in best:
                c.reasons = c.reasons + [r for r in best[k].reasons if r not in c.reasons]
            best[k] = c
        else:
            best[k].reasons += [r for r in c.reasons if r not in best[k].reasons]
    out = sorted(best.values(), key=lambda c: (c.start, -c.end))
    return out


def scan_repo(files: dict[str, str]) -> dict[str, list[Cand]]:
    """Step 1 per file, duplicates resolved; no repo-wide propagation yet."""
    return {rel: _resolve(scan_file(rel, text)) for rel, text in files.items()}


def candidates(files: dict[str, str]) -> dict[str, list[Cand]]:
    """Step 1 for a whole repo: scan + repo-wide propagation of confident values."""
    return propagate(scan_repo(files), files)


def propagate(per_file: dict[str, list[Cand]], files: dict[str, str]) -> dict[str, list[Cand]]:
    """Repo-wide propagation: a value we are sure about (bucket MASK) is masked wherever it appears."""
    sure = {}     # value -> (bucket for the copies, reasons for the copies)
    for rel, cs in per_file.items():
        for c in cs:
            if _propagatable(c):
                sure[c.value] = ("MASK", ["propagated", c.reasons[0] if c.reasons else "mask"])
    for rel, cs in per_file.items():
        for c in cs:
            if c.value not in sure and _propagatable_ask(c):
                sure[c.value] = ("ASK", ["propagated"] + c.reasons)     # same reasons -> same kind -> same question
    if sure:
        # one alternation regex (longest first) instead of one search per value
        vals = sorted(sure, key=len, reverse=True)
        rx = re.compile(r"(?<![A-Za-z0-9])(?:" + "|".join(map(re.escape, vals)) + r")(?![A-Za-z0-9])")
        for rel, text in files.items():
            have = {(c.start, c.end) for c in per_file[rel]}
            extra = [Cand(m.start(), m.end(), m.group(0), sure[m.group(0)][0], list(sure[m.group(0)][1]), "", "propagated")
                     for m in rx.finditer(text) if (m.start(), m.end()) not in have]
            if extra:
                per_file[rel] = _resolve(per_file[rel] + extra)
    return per_file


def dump_candidates(repo: Path, files: dict[str, str], cands: dict[str, list[Cand]]):
    d = os.environ.get("PRE_DUMP")
    if not d:
        return
    Path(d).mkdir(parents=True, exist_ok=True)
    data = {rel: [c.as_dict(files[rel]) for c in cs] for rel, cs in cands.items() if cs}
    (Path(d) / f"{Path(repo).name}.candidates.json").write_text(json.dumps(data, indent=1, ensure_ascii=False),
                                                                encoding="utf-8")


def _spans(repo, files, buckets):
    cands = candidates(files)
    dump_candidates(repo, files, cands)
    return {rel: [(c.start, c.end) for c in cs if c.bucket in buckets] for rel, cs in cands.items()}


def pre(repo, files):
    return _spans(repo, files, {"MASK", "ASK"})


def pre_strict(repo, files):
    return _spans(repo, files, {"MASK"})


REGISTRY = {"pre": pre, "pre_strict": pre_strict}
