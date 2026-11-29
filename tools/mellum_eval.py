"""Measure step 2 (pre_mellum) on a SMALL fixed set of repos: score, Mellum2's accuracy per kind, tokens, time.

    set -a; source .env; set +a
    python3 tools/mellum_eval.py --repos 3 --split holdout           # first N holdout repos (default)
    python3 tools/mellum_eval.py --ids 0ce78112 0a0d22aa             # explicit repos

* runs one repo at a time (--jobs 1), so requests in flight = MELLUM_THREADS (keep within your key's limit)
* MELLUM_CACHE defaults to results/mellum_cache: re-runs only pay for questions that changed
* MELLUM_LOG defaults to results/mellum_log: every question, its verdict and the doc snippets used
* accuracy per kind compares Mellum2's verdict with the labels: did a SAFE answer hide a real secret?
This spends tokens from the team key: start with 2-3 repos.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "organizers"))
sys.path.insert(0, str(ROOT / "tools"))
import score  # noqa: E402
from eval import split_repos  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repos", type=int, default=3, help="number of repos from the split")
    ap.add_argument("--split", default="holdout", choices=["tune", "holdout", "all"])
    ap.add_argument("--ids", nargs="*", help="explicit repo ids instead of --repos/--split")
    ap.add_argument("--timeout", type=float, default=300)
    a = ap.parse_args()
    if not os.environ.get("MELLUM_KEY"):
        sys.exit("MELLUM_KEY is not set (run: set -a; source .env; set +a)")
    os.environ.setdefault("MELLUM_CACHE", str(ROOT / "results" / "mellum_cache"))
    os.environ.setdefault("MELLUM_LOG", str(ROOT / "results" / "mellum_log"))
    bench = ROOT / "bench" / "dev"
    labs = [bench / f"{i}.labels.json" for i in a.ids] if a.ids else split_repos(bench, a.split)[:a.repos]

    gw = [sys.executable, str(ROOT / "gateway" / "gateway.py"), "--detector", "pre_mellum"]
    results = []
    for lp in labs:
        labels = json.loads(lp.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            r = score.score_repo(lp.parent / labels["repo"], labels, gw, a.timeout, Path(tmp))
        results.append(r)
        print(f"{labels['repo']}: {'ok' if r['ok'] else 'FAILED ' + r['error'][:80]}  {r['time']}s", flush=True)
    summ = score.aggregate(results)
    print("\npre_mellum:", {k: summ[k] for k in ("score", "recall_weighted", "decoy_precision", "integrity")})
    print("recall_by_category", json.dumps(summ["recall_by_category"], indent=1))

    # Mellum2 accuracy per kind, from the logs written by gateway/semantic/decide.py
    acc = defaultdict(Counter)
    tokens = Counter()
    for lp in labs:
        labels = json.loads(lp.read_text(encoding="utf-8"))
        log = Path(os.environ["MELLUM_LOG"]) / f"{labels['repo']}.mellum.json"
        if not log.exists():
            continue
        data = json.loads(log.read_text(encoding="utf-8"))
        for k in ("prompt_tokens", "completion_tokens", "requests", "cache_hits", "questions", "ask_candidates"):
            tokens[k] += int(data["summary"].get(k, 0) or 0)
        forms = defaultdict(list)
        for s in labels["secrets"]:
            forms[s["file"]] += s["forms"]
        repo = lp.parent / labels["repo"]
        for q in data["questions"]:
            rel, s0, e0 = q["members"][0]
            text = (repo / rel).read_bytes().decode("utf-8", "surrogateescape")
            val = text[s0:e0]
            truth = any(f and (val in f or f in val) for f in forms.get(rel, []))
            verdict = {True: "SECRET", False: "SAFE", None: "none"}[q["verdict"]]
            acc[q["kind"]][f"{'secret' if truth else 'not-secret'}->{verdict}"] += 1
    print("\nMellum2 verdicts per kind (label -> answer; 'secret->SAFE' are leaks Mellum2 caused):")
    for kind, c in sorted(acc.items()):
        print(f"  {kind:10s} " + "  ".join(f"{k}={v}" for k, v in sorted(c.items())))
    print("\ntotals:", dict(tokens))
    print(f"logs: {os.environ['MELLUM_LOG']}   cache: {os.environ['MELLUM_CACHE']}")


if __name__ == "__main__":
    main()
