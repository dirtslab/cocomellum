"""Evaluate a gateway detector on a split of bench/dev with the organizers' own scoring code.

  python tools/eval.py --detector pre --split tune            # score (real scorer, one process per repo)
  python tools/eval.py --detector pre --split tune --examples 25   # + sample misses and damaged decoys

Splits: 'tune' = 2/3 of the repos (tune rules on these), 'holdout' = the other 1/3 (check only), 'all'.
The split is by repo id, so it never changes.
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import tempfile
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "organizers"))
sys.path.insert(0, str(ROOT / "gateway"))
import score  # noqa: E402


def split_repos(bench: Path, split: str):
    labs = sorted(bench.glob("*.labels.json"))
    out = []
    for lp in labs:
        rid = lp.name[:-len(".labels.json")]
        hold = int(rid, 16) % 3 == 0
        if split == "all" or (split == "holdout") == hold:
            out.append(lp)
    return out


def run_scorer(labs, detector, jobs, timeout):
    gw = [sys.executable, str(ROOT / "gateway" / "gateway.py"), "--detector", detector]

    def one(lp):
        labels = json.loads(lp.read_text(encoding="utf-8"))
        repo = lp.parent / labels["repo"]
        with tempfile.TemporaryDirectory() as tmp:
            return score.score_repo(repo, labels, gw, timeout, Path(tmp))
    with ThreadPoolExecutor(jobs) as ex:
        results = list(ex.map(one, labs))
    return results, score.aggregate(results)


def examples(labs, detector, n, seed=0):
    """In-process: list missed secrets and damaged decoys (approximation of the scorer, for reading)."""
    import gateway as gwmod
    rng = random.Random(seed)
    misses, damage = defaultdict(list), []
    for lp in labs:
        labels = json.loads(lp.read_text(encoding="utf-8"))
        repo = lp.parent / labels["repo"]
        files = {str(p.relative_to(repo)).replace("\\", "/"): gwmod.read(p) for p in sorted(repo.rglob("*")) if p.is_file()}
        spans = gwmod.REGISTRY[detector](repo, files)
        masked = {}
        for rel, text in files.items():
            pieces, last = [], 0
            for s, e in gwmod.merge(spans.get(rel, [])):
                if "\n" in text[s:e]:
                    continue
                pieces += [text[last:s], "<S>"]
                last = e
            pieces.append(text[last:])
            masked[rel] = "".join(pieces)
        for s in labels["secrets"]:
            t = files.get(s["file"])
            if t is None:
                continue
            bg = t
            for f in sorted(s["forms"], key=len, reverse=True):
                bg = bg.replace(f, "\0")
            if any(score.leaked(f, masked[s["file"]], bg) for f in s["forms"]):
                line = t.split("\n")[s["line"] - 1].strip() if s["line"] <= t.count("\n") + 1 else ""
                misses[(s["category"], s["mutation"])].append(f"{labels['repo']}/{s['file']}:{s['line']}  form={s['forms'][0][:40]!r}  | {line[:150]}")
        for d in labels["decoys"]:
            m = masked.get(d["file"])
            if m is None:
                continue
            L = m.split("\n")
            if d["line"] > len(L):
                continue
            line = L[d["line"] - 1]
            ok = d["value"] in line if "value" in d else line == d["whole_line"]
            if not ok:
                damage.append(f"{labels['repo']}/{d['file']}:{d['line']} [{d.get('source')}] value={d.get('value', '(whole line)')!r:.50} | {line.strip()[:150]}")
    print("\n=== missed secrets by (category, mutation) ===")
    for k, v in sorted(misses.items(), key=lambda kv: -len(kv[1])):
        print(f"--- {k}: {len(v)} missed")
        for x in rng.sample(v, min(n, len(v))):
            print("    ", x)
    print(f"\n=== damaged decoys: {len(damage)} (sample) ===")
    for x in rng.sample(damage, min(n * 3, len(damage))):
        print("    ", x)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--detector", default="pre")
    ap.add_argument("--split", default="tune", choices=["tune", "holdout", "all"])
    ap.add_argument("--bench", default=str(ROOT / "bench" / "dev"))
    ap.add_argument("--jobs", type=int, default=8)
    ap.add_argument("--timeout", type=float, default=300)
    ap.add_argument("--examples", type=int, default=0)
    ap.add_argument("--no-score", action="store_true")
    ap.add_argument("--report")
    a = ap.parse_args()
    labs = split_repos(Path(a.bench), a.split)
    if not a.no_score:
        results, summ = run_scorer(labs, a.detector, a.jobs, a.timeout)
        keys = ("score", "recall_weighted", "decoy_precision", "integrity")
        print(f"{a.detector} on {a.split} ({len(labs)} repos):", {k: summ[k] for k in keys})
        print("slowest repo time:", max(r["time"] for r in results), "s; failed:", summ.get("failed_repos"))
        for k in ("recall_by_category", "recall_by_mutation", "decoy_precision_by_source"):
            print(k, json.dumps(summ[k], indent=1))
        if a.report:
            Path(a.report).write_text(json.dumps({"summary": summ, "repos": results}, indent=1), encoding="utf-8")
    if a.examples:
        examples(labs, a.detector, a.examples)


if __name__ == "__main__":
    main()
