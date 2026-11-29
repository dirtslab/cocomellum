"""Step 2 driver: detector 'pre_mellum' = step 1 candidates + docs verdicts + Mellum2 for what is still uncertain.

Flow for one repo (everything before step 4 is deterministic and free):
  1. step 1: preprocessing.pipeline.scan_repo -> candidates with MASK / ASK / DROP
  2. docs:   DocsIndex reads the repo's docs; ASK hosts/IPs the docs call internal -> MASK, public -> DROP;
             hosts in a zone the docs call internal (and IPs in an internal block) are masked repo-wide
  3. group:  remaining ASK candidates -> few questions (same value / same line template = one question)
  4. ask:    batches of questions to Mellum2, MELLUM_THREADS in parallel, until GATEWAY_BUDGET_S runs out.
             Big clusters (>= SAMPLE_MIN questions of one kind in one file, e.g. 180 prose hits in a test dump)
             are sampled: SAMPLE_K spread-out questions first; all SAFE -> the whole cluster is SAFE, all SECRET ->
             the whole cluster is SECRET, mixed or unanswered -> the rest is asked one by one.
             Order: credentials, IPs, hosts, personal data, then prose; bigger groups first within a kind.
  5. apply:  SAFE -> DROP for every candidate of that question; SECRET, unclear, failed or not asked -> MASK
  6. propagate confirmed values repo-wide (same as step 1), return the MASK spans

Without MELLUM_KEY (offline dev, or no network) step 4 is skipped and every ASK is masked, i.e. like 'pre'.

Env: MELLUM_KEY, MELLUM_URL, MELLUM_MODEL, MELLUM_THREADS (default 2), MELLUM_BATCH (questions per request,
default 12: the team key allows ~10 requests/min, so fuller requests go further), GATEWAY_BUDGET_S (seconds for
the whole detector incl. scanning, default 200, leaving margin under the 300 s limit),
MELLUM_CACHE=<dir> (dev answer cache), MELLUM_LOG=<dir> (write <repo>.mellum.json: every question + verdict).
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from preprocessing.extract import Cand, IP_RE
from preprocessing.pipeline import _resolve, dump_candidates, propagate, scan_repo
from preprocessing import rules as R

from .client import MellumClient
from .docs_index import DocsIndex
from .grouping import build_questions, kind_of
from .prompts import build_prompt, parse_answers


def _apply_docs(per_file: dict, files: dict, docs: DocsIndex) -> dict:
    """Docs verdicts for ASK hosts / IPs, plus repo-wide masking of hosts in internal zones / IPs in internal blocks."""
    stats = {"docs_internal": 0, "docs_public": 0, "docs_zone_hits": 0}
    for rel, cs in per_file.items():
        for c in cs:
            if c.bucket != "ASK" or kind_of(c) not in ("host", "ip"):
                continue
            v = docs.verdict(c.value)
            if v == "internal":
                c.bucket = "MASK"
                c.reasons.append("docs:internal")
                stats["docs_internal"] += 1
            elif v == "public" and not (kind_of(c) == "ip" and _private(c.value)):
                c.bucket = "DROP"
                c.reasons.append("docs:public")
                stats["docs_public"] += 1
    zones = docs.internal_zones()
    nets = docs.internal_networks()
    public = docs.public_hosts()
    if not zones and not nets:
        return stats
    zone_rx = re.compile(r"(?<![\w.@/\-])(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)*(?:"
                         + "|".join(map(re.escape, zones)) + r")(?![\w\-]|\.[a-z0-9])") if zones else None
    for rel, text in files.items():
        if "\x00" in text[:8000]:
            continue
        have = {(c.start, c.end) for c in per_file.get(rel, [])}
        extra = []
        if zone_rx:
            for m in zone_rx.finditer(text):
                h = m.group(0)
                if h in public or docs.host_verdict(h) == "public" or (m.start(), m.end()) in have:
                    continue
                extra.append(Cand(m.start(), m.end(), h, "MASK", ["docs:internal_zone"], "", "host"))
        if nets:
            import ipaddress
            for m in IP_RE.finditer(text):
                try:
                    a = ipaddress.ip_address(m.group(0).split("/")[0])
                except ValueError:
                    continue
                if any(a in n for n in nets) and (m.start(), m.end()) not in have:
                    extra.append(Cand(m.start(), m.end(), m.group(0), "MASK", ["docs:internal_block"], "", "ip"))
        if extra:
            stats["docs_zone_hits"] += len(extra)
            per_file[rel] = _resolve(per_file.get(rel, []) + extra)
    return stats


def _private(v: str) -> bool:
    import ipaddress
    try:
        return ipaddress.ip_address(v.split("/")[0]).is_private
    except ValueError:
        return False


KIND_ORDER = {"credential": 0, "ip": 1, "host": 2, "personal": 3, "person": 4, "prose": 5}
SAMPLE_KINDS = {"credential", "personal", "person", "prose"}   # hosts / IPs in one file can differ: no sampling
SAMPLE_MIN = 8
SAMPLE_K = 4


def _priority(q):
    return (KIND_ORDER.get(q.kind, 9), -q.weight, q.rep.rel, q.rep.cand.start)


def _verdicts_from_log(repo, questions: list, files: dict) -> dict:
    """Dev only (MELLUM_VERDICTS_FROM_LOG=<dir>): reuse verdicts of an earlier run's MELLUM_LOG, matched by
    (file, value). Lets us replay after rule changes even when batches (and so cached prompts) changed."""
    d = os.environ.get("MELLUM_VERDICTS_FROM_LOG")
    p = Path(d) / f"{Path(repo).name}.mellum.json" if d else None
    if not p or not p.exists():
        return {}
    known = {}
    for row in json.loads(p.read_text(encoding="utf-8")).get("questions", []):
        if row.get("verdict") is None:
            continue
        for rel, s, e in row["members"]:
            if rel in files:
                known[(rel, files[rel][s:e])] = row["verdict"]
    out = {}
    for q in questions:
        for m in [q.rep] + q.members:
            v = known.get((m.rel, m.cand.value))
            if v is not None:
                out[q.qid] = v
                break
    return out


def _ask_sampled(client: MellumClient, questions: list, files: dict, repo=None) -> tuple[dict, dict]:
    """Two rounds: small groups + samples of big clusters, then the rest of clusters whose sample disagreed.
    -> (verdicts {qid: True/False/None}, how {qid: 'asked' | 'sampled_safe' | 'sampled_secret'})"""
    logged = _verdicts_from_log(repo, questions, files) if repo is not None else {}
    questions = [q for q in questions if q.qid not in logged]
    clusters = defaultdict(list)
    first = []
    for q in questions:
        if q.kind in SAMPLE_KINDS:
            clusters[(q.rep.rel, q.kind)].append(q)
        else:
            first.append(q)
    deferred = []
    for qs in clusters.values():
        if len(qs) >= SAMPLE_MIN:
            idx = sorted({i * len(qs) // SAMPLE_K for i in range(SAMPLE_K)})
            sample = [qs[i] for i in idx]
            rest = [q for i, q in enumerate(qs) if i not in idx]
            first += sample
            deferred.append((sample, rest))
        else:
            first += qs
    verdicts = _ask_all(client, first, files)
    how = {qid: "asked" for qid in verdicts}
    second = []
    for sample, rest in deferred:
        vals = [verdicts.get(q.qid) for q in sample]
        if all(v is False for v in vals):
            for q in rest:
                verdicts[q.qid], how[q.qid] = False, "sampled_safe"
        elif all(v is True for v in vals):
            for q in rest:
                verdicts[q.qid], how[q.qid] = True, "sampled_secret"
        else:
            second += rest
    if second:
        more = _ask_all(client, second, files)
        verdicts.update(more)
        how.update({qid: "asked" for qid in more})
    verdicts.update(logged)
    how.update({qid: "asked" for qid in logged})
    return verdicts, how


def _ask_all(client: MellumClient, questions: list, files: dict) -> dict:
    """-> {qid: True/False/None}. Batches stay within one file where possible (shared context)."""
    questions = sorted(questions, key=_priority)
    batch_size = max(1, int(os.environ.get("MELLUM_BATCH", 12)))
    threads = max(1, int(os.environ.get("MELLUM_THREADS", 2)))
    batches, current, cur_file = [], [], None
    for q in questions:                     # questions are already sorted by priority
        if current and (len(current) >= batch_size or (q.rep.rel != cur_file and len(current) >= batch_size // 2)):
            batches.append(current)
            current = []
        current.append(q)
        cur_file = q.rep.rel
    if current:
        batches.append(current)

    def run(batch):
        if client.left() < 15:
            return {q.qid: None for q in batch}
        prompt = build_prompt(batch, files)
        answer = client.chat(prompt, max_tokens=1500 + 450 * len(batch))
        parsed = parse_answers(answer, len(batch))
        return {q.qid: parsed[i + 1] for i, q in enumerate(batch)}

    verdicts: dict = {}
    with ThreadPoolExecutor(threads) as pool:
        for res in pool.map(run, batches):
            verdicts.update(res)
    return verdicts


def decide(repo, files: dict) -> dict:
    t0 = time.monotonic()
    budget = float(os.environ.get("GATEWAY_BUDGET_S", 200))
    per_file = scan_repo(files)                                   # 1. step 1 (propagation runs at the end)
    docs = DocsIndex(files)                                       # 2. docs
    stats = _apply_docs(per_file, files, docs)
    questions = build_questions(per_file, files)                  # 3. group
    for q in questions:
        if q.kind in ("host", "ip"):
            q.docs = docs.snippets_for(q.rep.cand.value)
    client = MellumClient.from_env(deadline=t0 + budget)
    # kinds Mellum2 is not asked about (stay masked): on dev, ~95% of ASK IPs and ~80% of ASK personal data were real
    # secrets, and Mellum2's SAFE answers there were mostly leaks. MELLUM_SKIP_KINDS="" asks everything again.
    skip = {k.strip() for k in os.environ.get("MELLUM_SKIP_KINDS", "ip,personal").split(",") if k.strip()}
    to_ask = [q for q in questions if q.kind not in skip]
    verdicts, how = _ask_sampled(client, to_ask, files, repo) if client and to_ask else ({}, {})   # 4. ask
    asked = safe = secret = unclear = 0
    sampled = sum(1 for h in how.values() if h.startswith("sampled"))
    for q in questions:                                           # 5. apply (fail closed)
        v = verdicts.get(q.qid)
        asked += how.get(q.qid) == "asked"
        if v is False:
            safe += 1
            new, why = "DROP", "mellum:" + ("sampled_safe" if how.get(q.qid) == "sampled_safe" else "safe")
        else:
            secret += v is True
            unclear += v is None
            new = "MASK"
            if v is True:
                why = "mellum:" + ("sampled_secret" if how.get(q.qid) == "sampled_secret" else "secret")
            elif q.kind in skip:
                why = "mellum:skipped_kind"
            else:
                why = "mellum:no_answer" if client else "no_mellum"
        for m in q.members:
            m.cand.bucket = new
            m.cand.reasons.append(why)
    per_file = propagate(per_file, files)                         # 6. repo-wide consistency
    summary = {"repo": Path(repo).name, "questions": len(questions),
               "ask_candidates": sum(q.weight for q in questions), "asked": asked, "decided_by_sample": sampled,
               "safe": safe,
               "secret": secret, "unclear_or_unasked": unclear, "seconds": round(time.monotonic() - t0, 1),
               **stats, **(client.stats if client else {"mellum": "off (no MELLUM_KEY)"})}
    print("pre_mellum " + json.dumps(summary), file=sys.stderr)
    _log(repo, files, questions, verdicts, how, summary, client)
    dump_candidates(repo, files, per_file)
    return per_file


def _log(repo, files, questions, verdicts, how, summary, client):
    d = os.environ.get("MELLUM_LOG")
    if not d:
        return
    Path(d).mkdir(parents=True, exist_ok=True)
    rows = [{"qid": q.qid, "kind": q.kind, "verdict": verdicts.get(q.qid), "how": how.get(q.qid),
             "value": q.rep.cand.value[:120],
             "reasons": q.rep.cand.reasons, "file": q.rep.rel, "template": q.template[:200], "docs": q.docs,
             "members": [[m.rel, m.cand.start, m.cand.end] for m in q.members]} for q in questions]
    out = {"summary": summary, "limits": client.limits if client else {}, "questions": rows}
    (Path(d) / f"{Path(repo).name}.mellum.json").write_text(json.dumps(out, indent=1, ensure_ascii=False),
                                                            encoding="utf-8")


def pre_mellum(repo, files):
    per_file = decide(repo, files)
    return {rel: [(c.start, c.end) for c in cs if c.bucket == "MASK"] for rel, cs in per_file.items()}


REGISTRY = {"pre_mellum": pre_mellum}
