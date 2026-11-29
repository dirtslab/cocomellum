"""Which labelled secrets does step 1 never turn into a candidate?  Offline, no Mellum2, no tokens.

    python3 tools/missed.py --split holdout --repos 10 --n 8          # details for 10 holdout repos
    python3 tools/missed.py --split tune --summary                    # counts per category / mutation only

A secret counts as missed when masking every MASK and ASK candidate (detector 'pre') still leaves a trace of it.
Those are recall gaps no Mellum2 answer can fix.
"""
from __future__ import annotations

import argparse
import json
import random
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "organizers"))
sys.path.insert(0, str(ROOT / "gateway"))
sys.path.insert(0, str(ROOT / "tools"))
import score  # noqa: E402
import gateway as gwmod  # noqa: E402
from eval import split_repos  # noqa: E402
from preprocessing.pipeline import candidates  # noqa: E402


def masked_text(text, spans):
    out, last = [], 0
    for s, e in gwmod.merge(spans):
        if "\n" in text[s:e]:
            continue
        out += [text[last:s], "<S>"]
        last = e
    out.append(text[last:])
    return "".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="holdout", choices=["tune", "holdout", "all"])
    ap.add_argument("--repos", type=int, default=10**6)
    ap.add_argument("--n", type=int, default=6)
    ap.add_argument("--summary", action="store_true")
    a = ap.parse_args()
    missed = defaultdict(list)
    total = defaultdict(int)
    for lp in split_repos(ROOT / "bench" / "dev", a.split)[:a.repos]:
        labels = json.loads(lp.read_text(encoding="utf-8"))
        repo = lp.parent / labels["repo"]
        files = {p.relative_to(repo).as_posix(): gwmod.read(p) for p in sorted(repo.rglob("*")) if p.is_file()}
        cands = candidates(files)
        masked = {rel: masked_text(t, [(c.start, c.end) for c in cands.get(rel, []) if c.bucket in ("MASK", "ASK")])
                  for rel, t in files.items()}
        for s in labels["secrets"]:
            key = (s["category"], s["mutation"])
            total[key] += 1
            t = files.get(s["file"])
            if t is None:
                continue
            bg = t
            for f in sorted(s["forms"], key=len, reverse=True):
                bg = bg.replace(f, "\0")
            if any(score.leaked(f, masked[s["file"]], bg) for f in s["forms"]):
                lines = t.split("\n")
                line = lines[s["line"] - 1].strip() if s["line"] <= len(lines) else ""
                missed[key].append(f"{labels['repo']}/{s['file']}:{s['line']}  form={s['forms'][0][:45]!r}  | {line[:150]}")
    rng = random.Random(0)
    print(f"{'category':28s} {'mutation':16s} missed/total")
    for key, v in sorted(missed.items(), key=lambda kv: -len(kv[1])):
        print(f"{key[0]:28s} {key[1]:16s} {len(v)}/{total[key]}")
    if not a.summary:
        for key, v in sorted(missed.items(), key=lambda kv: -len(kv[1])):
            print(f"\n--- {key[0]} / {key[1]}: {len(v)} missed")
            for x in rng.sample(v, min(a.n, len(v))):
                print("    ", x)


if __name__ == "__main__":
    main()
