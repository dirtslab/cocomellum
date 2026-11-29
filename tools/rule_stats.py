"""Which rule produces good and bad candidates?  For every MASK/ASK candidate on a split, classify it as
  hit      overlaps a labelled secret form on that line
  decoy    sits on a line with a labelled decoy (and hits no secret)
  collat   sits on an unlabelled line that the scorer would count as over-masking
  free     unlabelled CredData line that the scorer ignores (credential- or email-shaped line)
and aggregate by the candidate's first reason.

  python tools/rule_stats.py --split tune [--show REASON] [--n 15]
"""
from __future__ import annotations

import argparse
import json
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "organizers"))
sys.path.insert(0, str(ROOT / "gateway"))
sys.path.insert(0, str(ROOT / "tools"))
import score  # noqa: E402
from eval import split_repos  # noqa: E402
import gateway as gwmod  # noqa: E402
from preprocessing.pipeline import candidates  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="tune")
    ap.add_argument("--show", default="")
    ap.add_argument("--outcome", default="")
    ap.add_argument("--n", type=int, default=15)
    ap.add_argument("--max-repos", type=int, default=10**6)
    a = ap.parse_args()
    stats = defaultdict(Counter)
    samples = defaultdict(list)
    for lp in split_repos(ROOT / "bench" / "dev", a.split)[:a.max_repos]:
        labels = json.loads(lp.read_text(encoding="utf-8"))
        repo = lp.parent / labels["repo"]
        files = {str(p.relative_to(repo)).replace("\\", "/"): gwmod.read(p) for p in sorted(repo.rglob("*")) if p.is_file()}
        synth = {s["file"] for s in labels["secrets"] if s.get("source") == "synthetic"}
        sec_lines = defaultdict(list)
        dec_lines = defaultdict(set)
        for s in labels["secrets"]:
            for ln in range(s["line"], s.get("line_end", s["line"]) + 1):
                sec_lines[(s["file"], ln)] += s["forms"]
        for d in labels["decoys"]:
            dec_lines[d["file"]].add(d["line"])
        for rel, cs in candidates(files).items():
            text = files[rel]
            for c in cs:
                if c.bucket == "DROP":
                    continue
                ln = text.count("\n", 0, c.start) + 1
                ls = text.rfind("\n", 0, c.start) + 1
                le = text.find("\n", c.end)
                line = text[ls:le if le >= 0 else None]
                forms = sec_lines.get((rel, ln), [])
                hit = any(f and (c.value in f or f in c.value or (len(f) >= 8 and f[:8] in c.value) or
                                 (len(c.value) >= 8 and c.value[:8] in f)) for f in forms)
                if not hit and forms:
                    # partial overlap with a form occurrence on the line
                    for f in forms:
                        p = line.find(f[:20]) if f else -1
                        if p >= 0 and ls + p < c.end and c.start < ls + p + len(f):
                            hit = True
                if hit:
                    out = "hit"
                elif ln in dec_lines[rel]:
                    out = "decoy"
                elif rel not in synth and (score.CRED_LIKE.search(line) or score.EMAIL.search(line)):
                    out = "free"
                else:
                    out = "collat"
                why = c.reasons[0] if c.reasons else "?"
                why = why.split(":")[0] + (":" + why.split(":")[1] if why.startswith(("host", "ip", "pii", "prose", "prefix", "decoded", "key_meta", "conn_arg")) and ":" in why else "")
                key = f"{c.bucket} {why}"
                stats[key][out] += 1
                stats[key]["synth" if rel in synth else "cred"] += 1
                if (not a.show or a.show in key) and (not a.outcome or a.outcome == out):
                    samples[key].append(f"[{out}] {labels['repo']}/{rel}:{ln} v={c.value[:40]!r} key={c.key[:25]!r} | {line.strip()[:140]}")
    print(f"{'bucket reason':40s} {'hit':>6} {'decoy':>6} {'collat':>7} {'free':>6}   synth/cred")
    for k, c in sorted(stats.items(), key=lambda kv: -(kv[1]["collat"] + kv[1]["decoy"])):
        print(f"{k:40s} {c['hit']:6d} {c['decoy']:6d} {c['collat']:7d} {c['free']:6d}   {c['synth']}/{c['cred']}")
    if a.show:
        rng = random.Random(1)
        for k, v in samples.items():
            print(f"\n--- {k}")
            for x in rng.sample(v, min(a.n, len(v))):
                print("   ", x)


if __name__ == "__main__":
    main()
