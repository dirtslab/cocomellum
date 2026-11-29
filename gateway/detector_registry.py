"""Every detector the Air gateways and the IDE bridge can run, by MPG_DETECTOR name (default `pre_mellum`).

    starter/detectors.py      noop, regex, entropy, mellum            (the organizers' starter)
    gateway/preprocessing/    pre        step 1 only, masks MASK + ASK (no network)
                              pre_strict step 1 only, masks MASK
    gateway/semantic/         pre_mellum step 1, then Mellum2 decides the ASK candidates (the submission's detector)

The teammate's modules are used as they are. pre_mellum here is the same flow as semantic.decide.decide() (step 1,
docs, grouping, Mellum2, propagation, built from its functions), plus the project's shared verdict file
(gateway/verdicts.py), so the IDE plugin and both gateways give a value the same verdict:

  1. step 1 candidates (MASK / ASK / DROP), docs verdicts for ASK hosts and IPs; those docs verdicts are recorded
  2. every ASK candidate whose value has a recorded verdict takes it (no question)
  3. the rest goes to Mellum2 (within GATEWAY_BUDGET_S); every definite answer is recorded, and the verdict in
     effect after recording is applied (another process may have recorded the value first)
  4. no answer, no key, out of time -> MASK (fail closed), nothing recorded, asked again next time
  5. repo-wide propagation, as in decide()

`repo` must be the project root: it names the verdict file. Without MELLUM_KEY step 3 asks nothing, so recorded
verdicts still apply and everything else unsure is masked.

for_text(name, project): the detector for free text (an ACP prompt, a live model request). pre_mellum would ask
Mellum2 on every prompt and every streamed request, so free text gets step 1 only: MASK, and ASK unless the
project's verdict file says SAFE. Never a Mellum2 call.

Defaults for pre_mellum, only where the variable is unset: GATEWAY_BUDGET_S=45 (the shadow build blocks
session/new, the live scan is awaited for MPG_LIVE_SCAN_WAIT=60 s) and MELLUM_CACHE=$MPG_CACHE/mellum-answers
(0700, answers by exact prompt).
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
for _p in (HERE.parent / "starter", HERE):  # callers normally set these up already; never reorder theirs
    if str(_p) not in sys.path:
        sys.path.append(str(_p))

import detectors  # noqa: E402  starter/detectors.py (or whatever `detectors` the caller put first)
from preprocessing import pipeline  # noqa: E402
from preprocessing.pipeline import dump_candidates, propagate, scan_repo  # noqa: E402
from semantic import decide as semantic  # noqa: E402
from rules import cache_dir, private_dir, sha  # noqa: E402
from verdicts import Verdicts  # noqa: E402

DEFAULT = "pre_mellum"
DEFAULT_BUDGET_S = "45"


def _interactive_defaults() -> None:
    if not os.environ.get("GATEWAY_BUDGET_S"):
        os.environ["GATEWAY_BUDGET_S"] = DEFAULT_BUDGET_S
    if not os.environ.get("MELLUM_CACHE"):
        os.environ["MELLUM_CACHE"] = str(private_dir(cache_dir() / "mellum-answers"))


def _docs_verdicts(per_file: dict) -> dict[str, bool]:
    out: dict[str, bool] = {}
    for cs in per_file.values():
        for c in cs:
            if c.bucket in ("MASK", "DROP") and any(r.startswith("docs:") for r in c.reasons):
                out[c.value] = out.get(c.value, False) or c.bucket == "MASK"  # secret anywhere wins
    return out


def decide(repo, files: dict, store: Verdicts | None) -> dict:
    """semantic.decide.decide() with the verdict file (see the module doc) -> {rel: [Cand]}."""
    _interactive_defaults()
    t0 = time.monotonic()
    budget = float(os.environ.get("GATEWAY_BUDGET_S") or DEFAULT_BUDGET_S)
    per_file = scan_repo(files)                                                   # 1. step 1
    docs = semantic.DocsIndex(files)
    stats = semantic._apply_docs(per_file, files, docs)
    from_store = 0
    if store is not None:
        store.record(_docs_verdicts(per_file), "docs")
        known = store.lookup({c.value for cs in per_file.values() for c in cs if c.bucket == "ASK"})
        for cs in per_file.values():                                              # 2. recorded verdicts
            for c in cs:
                v = known.get(c.value) if c.bucket == "ASK" else None
                if v is not None:
                    c.bucket = "MASK" if v else "DROP"
                    c.reasons.append("verdict:secret" if v else "verdict:safe")
                    from_store += 1
    questions = semantic.build_questions(per_file, files)                         # 3. Mellum2
    for q in questions:
        if q.kind in ("host", "ip"):
            q.docs = docs.snippets_for(q.rep.cand.value)
    client = semantic.MellumClient.from_env(deadline=t0 + budget)
    verdicts, how = semantic._ask_sampled(client, questions, files, repo) if client and questions else ({}, {})
    answered: dict[str, bool] = {}
    for q in questions:
        v = verdicts.get(q.qid)
        if v is not None:
            for m in q.members:
                answered[m.cand.value] = answered.get(m.cand.value, False) or v   # secret anywhere wins
    effective = store.record(answered, "mellum") if store is not None else answered
    safe = secret = unclear = 0
    for q in questions:
        v = verdicts.get(q.qid)
        for m in q.members:
            e = effective.get(m.cand.value, v) if v is not None else None
            if e is False:
                m.cand.bucket = "DROP"
                m.cand.reasons.append("mellum:" + ("sampled_safe" if how.get(q.qid) == "sampled_safe" else "safe"))
            else:                                                                 # 4. fail closed
                m.cand.bucket = "MASK"
                m.cand.reasons.append("mellum:secret" if e else ("mellum:no_answer" if client else "no_mellum"))
        safe += v is False
        secret += v is True
        unclear += v is None
    per_file = propagate(per_file, files)                                         # 5. propagation
    summary = {"repo": Path(repo).name, "from_verdict_file": from_store, "questions": len(questions),
               "asked": sum(1 for h in how.values() if h == "asked"), "safe": safe, "secret": secret,
               "unclear_or_unasked": unclear, "seconds": round(time.monotonic() - t0, 1), **stats,
               **(client.stats if client else {"mellum": "off (no MELLUM_KEY)"})}
    print("pre_mellum " + json.dumps(summary), file=sys.stderr)
    semantic._log(repo, files, questions, verdicts, how, summary, client)
    dump_candidates(repo, files, per_file)
    return per_file


def pre_mellum(repo, files):
    store = Verdicts.for_project(repo) if repo is not None else None
    per_file = decide(Path(repo) if repo is not None else Path("text"), files, store)
    return {rel: [(c.start, c.end) for c in cs if c.bucket == "MASK"] for rel, cs in per_file.items()}


# In place, so a registry entry added or patched by a caller or a test (detectors.REGISTRY[...] = ...) is seen
# by every user of this module, and theirs by us.
REGISTRY = detectors.REGISTRY
for _name, _fn in {**pipeline.REGISTRY, "pre_mellum": pre_mellum}.items():
    REGISTRY.setdefault(_name, _fn)


def names() -> list[str]:
    return sorted(REGISTRY)


def check(name: str) -> str:
    if name not in REGISTRY:
        raise ValueError(f"unknown detector {name!r} (choose from {', '.join(names())})")
    return name


def repo_level(name: str) -> bool:
    """Does the detector read the repo as a whole (docs index, repo-wide propagation, one Mellum2 budget)? Then
    call it once for all files, not per batch."""
    return REGISTRY[name] is pre_mellum


def _is_safe(value: str, safe: frozenset) -> bool:
    """SAFE in the verdict file, as it is or JSON-unescaped (request bodies carry `a\\"b`, files carry `a"b`)."""
    if not safe:
        return False
    if sha(value) in safe:
        return True
    if "\\" in value:
        try:
            raw = json.loads(f'"{value}"')
        except ValueError:
            return False
        return isinstance(raw, str) and sha(raw) in safe
    return False


def for_text(name: str, project=None):
    """The detector for free text (see the module doc): (repo or None, {name: text}) -> {name: spans}. Its
    `verdicts` attribute is the project's verdict file (None without one): cache its results on
    verdicts.refresh() (the generation) as well as on the text."""
    if REGISTRY[name] is not pre_mellum:
        fn = REGISTRY[name]

        def plain(repo, files):
            return fn(repo if repo is not None else Path("text"), files) or {}
        plain.verdicts = None
        return plain
    store = Verdicts.for_project(project) if project is not None else None

    def step1(repo, files):
        cands = pipeline.candidates(files)
        safe = store.safe_hashes() if store is not None else frozenset()
        return {rel: [(c.start, c.end) for c in cs
                      if c.bucket == "MASK" or (c.bucket == "ASK" and not _is_safe(c.value, safe))]
                for rel, cs in cands.items()}
    step1.verdicts = store
    return step1
