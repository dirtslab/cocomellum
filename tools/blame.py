"""Who caused each miss and each damaged decoy: step 1 (preprocessing) or step 2 (docs / Mellum2)?
Free: replays logged Mellum2 verdicts (MELLUM_VERDICTS_FROM_LOG) with the current code, no network.

    python3 tools/blame.py --split holdout --repos 20

Missed secrets:
  step1: not a candidate   no rule found it at all
  step1: dropped           a rule found it but decided DROP (placeholder, metadata key, data file, ...)
  mellum: said SAFE        it was a question and Mellum2 answered SAFE
  docs: said public        the docs reader settled it as public
Damaged decoys / over-masking (counted per masked span on a labelled-decoy or unlabelled line):
  step1 MASK | docs | mellum SECRET | no answer (fail closed) | propagated
"""
from __future__ import annotations

import argparse
import io
import json
import os
import sys
from collections import Counter
from contextlib import redirect_stderr
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "organizers"))
sys.path.insert(0, str(ROOT / "gateway"))
sys.path.insert(0, str(ROOT / "tools"))
os.environ["MELLUM_REPLAY"] = "1"
os.environ.setdefault("MELLUM_CACHE", str(ROOT / "results" / "mellum_cache"))
os.environ.setdefault("MELLUM_VERDICTS_FROM_LOG", str(ROOT / "results" / "mellum_log"))
os.environ.pop("MELLUM_LOG", None)

import score  # noqa: E402
import gateway as gwmod  # noqa: E402
from eval import split_repos  # noqa: E402
from attribution import outcome, source_of  # noqa: E402
from missed import masked_text  # noqa: E402
from semantic.decide import decide  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="holdout")
    ap.add_argument("--repos", type=int, default=20)
    ap.add_argument("--skip", type=int, default=0)
    ap.add_argument("--ids", nargs="*")
    a = ap.parse_args()
    bench = ROOT / "bench" / "dev"
    labs = [bench / f"{i}.labels.json" for i in a.ids] if a.ids else split_repos(bench, a.split)[a.skip:a.skip + a.repos]
    miss, damage = Counter(), Counter()
    total_w = missed_w = 0.0
    for lp in labs:
        labels = json.loads(lp.read_text(encoding="utf-8"))
        repo = lp.parent / labels["repo"]
        files = {p.relative_to(repo).as_posix(): gwmod.read(p) for p in sorted(repo.rglob("*")) if p.is_file()}
        with redirect_stderr(io.StringIO()):
            per_file = decide(repo, files)
        masked = {rel: masked_text(t, [(c.start, c.end) for c in per_file.get(rel, []) if c.bucket == "MASK"])
                  for rel, t in files.items()}
        for s in labels["secrets"]:
            w = score.weight(s["mutation"])
            total_w += w
            t = files.get(s["file"])
            if t is None:
                continue
            bg = t
            for f in sorted(s["forms"], key=len, reverse=True):
                bg = bg.replace(f, "\0")
            if not any(score.leaked(f, masked[s["file"]], bg) for f in s["forms"]):
                continue
            missed_w += w
            # which candidates touched this secret?
            spans = []
            for f in s["forms"]:
                i = t.find(f)
                while f and i >= 0:
                    spans.append((i, i + len(f)))
                    i = t.find(f, i + 1)
            touching = [c for c in per_file.get(s["file"], []) if any(c.start < e and s0 < c.end for s0, e in spans)]
            reasons = " ".join(r for c in touching for r in c.reasons)
            if not touching:
                why = "step1: not a candidate"
            elif "mellum:safe" in reasons or "mellum:sampled_safe" in reasons:
                why = "mellum: said SAFE"
            elif "docs:public" in reasons:
                why = "docs: said public"
            elif all(c.bucket == "DROP" for c in touching):
                why = "step1: dropped"
            else:
                why = "partly masked (a trace left)"
            miss[why] += w
        synth = {x["file"] for x in labels["secrets"] if x.get("source") == "synthetic"}
        from collections import defaultdict
        sec_lines, dec_lines = defaultdict(list), defaultdict(set)
        for x in labels["secrets"]:
            for ln in range(x["line"], x.get("line_end", x["line"]) + 1):
                sec_lines[(x["file"], ln)] += x["forms"]
        for d in labels["decoys"]:
            dec_lines[d["file"]].add(d["line"])
        for rel, cs in per_file.items():
            for c in cs:
                if c.bucket != "MASK":
                    continue
                out, _, _ = outcome(c, rel, files[rel], synth, sec_lines, dec_lines)
                if out in ("decoy", "collat"):
                    src = source_of(c)
                    src = {"step1": "step1 MASK rule", "docs": "docs: internal", "propagated": "propagated",
                           "mellum:secret": "mellum: said SECRET", "mellum:sampled_secret": "mellum: said SECRET (sampled)",
                           "mellum:no_answer": "no answer (fail closed)", "no_mellum": "no answer (fail closed)"}.get(src, src)
                    damage[src] += 1
    print(f"repos: {len(labs)}   missed weighted recall: {missed_w:.0f} of {total_w:.0f} ({missed_w / total_w:.1%})")
    print("\nMISSED SECRETS (weighted; plain real-code secrets count 1, disguised/generated 2):")
    for k, v in miss.most_common():
        print(f"  {k:32s} {v:5.0f}   ({v / max(missed_w, 1):.0%} of misses)")
    print("\nOVER-MASKING (masked spans on decoy / unlabelled lines):")
    tot = sum(damage.values())
    for k, v in damage.most_common():
        print(f"  {k:32s} {v:5d}   ({v / max(tot, 1):.0%})")


if __name__ == "__main__":
    main()
