"""Where do pre_mellum's hits and damage come from?  Free: replays Mellum2 answers from the cache.

    python3 tools/attribution.py --repos 10 --split holdout            # same repos as mellum_eval.py
    python3 tools/attribution.py --ids 0f133e09 --show "mellum:secret personal" --outcome collat

1. per repo: the organizers' scorer on the replayed run (MELLUM_REPLAY=1, no network, no tokens)
2. every MASKED span, grouped by who decided it and which step-1 rule found it:
     source = step1 (MASK rule) | docs | mellum:secret | mellum:sampled_secret | mellum:no_answer | propagated
   outcome = hit (real secret) | decoy (labelled decoy line) | collat (unlabelled line the scorer counts as damage)
             | free (unlabelled CredData line the scorer ignores: credential- or email-shaped)
Questions missing from the cache count as no answer (masked), exactly like a failed request.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import random
import sys
import tempfile
from collections import Counter, defaultdict
from contextlib import redirect_stderr
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "organizers"))
sys.path.insert(0, str(ROOT / "gateway"))
sys.path.insert(0, str(ROOT / "tools"))
os.environ["MELLUM_REPLAY"] = "1"
os.environ.setdefault("MELLUM_CACHE", str(ROOT / "results" / "mellum_cache"))
os.environ.pop("MELLUM_LOG", None)
os.environ.setdefault("MELLUM_VERDICTS_FROM_LOG", str(ROOT / "results" / "mellum_log"))   # verdicts of the last live run

import score  # noqa: E402
import gateway as gwmod  # noqa: E402
from eval import split_repos  # noqa: E402
from semantic.decide import decide  # noqa: E402
from semantic.grouping import kind_of  # noqa: E402


def source_of(c) -> str:
    for r in c.reasons:
        if r.startswith("mellum:"):
            return r
    if any(r.startswith("docs:") for r in c.reasons):
        return "docs"
    if c.kind == "propagated" or "propagated" in c.reasons:
        return "propagated"
    return "step1"


def rule_of(c) -> str:
    r = next((x for x in c.reasons if not x.startswith(("mellum:", "docs:", "propagated", "data_file"))), "?")
    head = r.split(":")[0]
    if head in ("host", "ip", "pii", "prose", "prefix", "decoded", "conn_arg") and ":" in r:
        return head + ":" + r.split(":")[1].split("#")[0]
    return head


def outcome(c, rel, text, synth, sec_lines, dec_lines):
    ln = text.count("\n", 0, c.start) + 1
    ls = text.rfind("\n", 0, c.start) + 1
    le = text.find("\n", c.end)
    line = text[ls:le if le >= 0 else None]
    for f in sec_lines.get((rel, ln), []):
        if f and (c.value in f or f in c.value or (len(f) >= 8 and f[:8] in c.value)):
            return "hit", ln, line
        p = line.find(f[:20]) if f else -1
        if p >= 0 and ls + p < c.end and c.start < ls + p + len(f):
            return "hit", ln, line
    if ln in dec_lines[rel]:
        return "decoy", ln, line
    if rel not in synth and (score.CRED_LIKE.search(line) or score.EMAIL.search(line)):
        return "free", ln, line
    return "collat", ln, line


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repos", type=int, default=10)
    ap.add_argument("--split", default="holdout", choices=["tune", "holdout", "all"])
    ap.add_argument("--ids", nargs="*")
    ap.add_argument("--show", default="", help="print samples for rows containing all these words")
    ap.add_argument("--outcome", default="", help="only samples with this outcome (hit/decoy/collat/free)")
    ap.add_argument("--n", type=int, default=12)
    ap.add_argument("--no-score", action="store_true", help="skip the per-repo scorer run")
    a = ap.parse_args()
    bench = ROOT / "bench" / "dev"
    labs = [bench / f"{i}.labels.json" for i in a.ids] if a.ids else split_repos(bench, a.split)[:a.repos]

    if not a.no_score:
        print("per repo (organizers' scorer, replayed answers):")
        gw = [sys.executable, str(ROOT / "gateway" / "gateway.py"), "--detector", "pre_mellum"]
        results = []
        for lp in labs:
            labels = json.loads(lp.read_text(encoding="utf-8"))
            with tempfile.TemporaryDirectory() as tmp:
                r = score.score_repo(lp.parent / labels["repo"], labels, gw, 300, Path(tmp))
            results.append(r)
            one = score.aggregate([r])
            n_dec = len(r["decoys_intact"])
            print(f"  {labels['repo']}: score {one['score']:6.2f}  recall {one['recall_weighted']:.2f}  "
                  f"precision {one['decoy_precision']:.2f}  damaged {n_dec - sum(r['decoys_intact'])}/{n_dec}  "
                  f"({Counter(s for s, ok in zip(r['decoy_sources'], r['decoys_intact']) if not ok)})")
        tot = score.aggregate(results)
        print("  ALL:", {k: tot[k] for k in ("score", "recall_weighted", "decoy_precision")})

    stats = defaultdict(Counter)
    samples = defaultdict(list)
    for lp in labs:
        labels = json.loads(lp.read_text(encoding="utf-8"))
        repo = lp.parent / labels["repo"]
        files = {p.relative_to(repo).as_posix(): gwmod.read(p) for p in sorted(repo.rglob("*")) if p.is_file()}
        with redirect_stderr(io.StringIO()):
            per_file = decide(repo, files)
        synth = {s["file"] for s in labels["secrets"] if s.get("source") == "synthetic"}
        sec_lines, dec_lines = defaultdict(list), defaultdict(set)
        for s in labels["secrets"]:
            for ln in range(s["line"], s.get("line_end", s["line"]) + 1):
                sec_lines[(s["file"], ln)] += s["forms"]
        for d in labels["decoys"]:
            dec_lines[d["file"]].add(d["line"])
        for rel, cs in per_file.items():
            text = files[rel]
            for c in cs:
                if c.bucket != "MASK":
                    continue
                out, ln, line = outcome(c, rel, text, synth, sec_lines, dec_lines)
                key = f"{source_of(c):22s} {kind_of(c):10s} {rule_of(c)}"
                stats[key][out] += 1
                words = a.show.split()
                if words and all(w in key for w in words) and (not a.outcome or a.outcome == out):
                    samples[key].append(f"[{out}] {labels['repo']}/{rel}:{ln} v={c.value[:40]!r} | {line.strip()[:130]}")

    print(f"\n{'source':22s} {'kind':10s} {'step-1 rule':24s} {'hit':>5} {'decoy':>6} {'collat':>7} {'free':>5}")
    for key, c in sorted(stats.items(), key=lambda kv: -(kv[1]["decoy"] + kv[1]["collat"])):
        print(f"{key:58s} {c['hit']:5d} {c['decoy']:6d} {c['collat']:7d} {c['free']:5d}")
    rng = random.Random(1)
    for key, v in samples.items():
        print(f"\n--- {key}")
        for x in rng.sample(v, min(a.n, len(v))):
            print("   ", x)


if __name__ == "__main__":
    main()
