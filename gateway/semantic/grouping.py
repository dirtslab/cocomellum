"""Turn ASK candidates into as few Mellum2 questions as possible.

1. One question per unique value: the same host in 40 files is asked once, the answer applies everywhere.
2. Line templates: replace the value on its line by <V>. When >= TEMPLATE_MIN candidates of a credential-like kind
   share a template ("PrivateKey=<V>" 500 times in one test-vector file), they become ONE question.
   Hosts, IPs and personal data are only merged by value: a table row template would mix internal and public hosts.
3. Priority: questions covering more candidates come first, so the time budget cuts off the least valuable ones.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

TEMPLATE_MIN = 3
VALUE_ONLY_KINDS = {"host", "ip", "person", "personal"}


@dataclass
class Member:
    rel: str
    cand: object            # preprocessing.extract.Cand


@dataclass
class Question:
    qid: int
    kind: str
    rep: Member                                   # the candidate shown to Mellum2
    members: list = field(default_factory=list)   # every candidate that gets the same answer
    template: str = ""
    docs: list = field(default_factory=list)      # doc snippets (filled by decide.py)

    @property
    def weight(self) -> int:
        return len(self.members)


def kind_of(cand) -> str:
    r = " ".join(cand.reasons)
    if "host:" in r:
        return "host"
    if "ip:" in r:
        return "ip"
    if "pii:name" in r:
        return "person"
    if "pii:" in r:
        return "personal"
    if "prose:" in r:
        return "prose"
    return "credential"


def template_of(text: str, cand) -> str:
    ls = text.rfind("\n", 0, cand.start) + 1
    le = text.find("\n", cand.end)
    le = le if le >= 0 else len(text)
    left = text[max(ls, cand.start - 120):cand.start]
    right = text[cand.end:min(le, cand.end + 120)]
    return re.sub(r"\s+", " ", f"{left}<V>{right}").strip()


class _UF:
    def __init__(self):
        self.p = {}

    def find(self, x):
        self.p.setdefault(x, x)
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a, b):
        self.p[self.find(a)] = self.find(b)


def build_questions(per_file: dict, files: dict) -> list[Question]:
    members = []
    for rel, cs in per_file.items():
        for c in cs:
            if c.bucket == "ASK":
                members.append(Member(rel, c))
    if not members:
        return []
    uf = _UF()
    by_value: dict = {}
    by_template: dict = {}
    kinds, temps = [], []
    for i, m in enumerate(members):
        k = kind_of(m.cand)
        t = template_of(files[m.rel], m.cand)
        kinds.append(k)
        temps.append(t)
        uf.find(i)
        joined = next((r[7:] for r in m.cand.reasons if r.startswith("joined:")), None)
        vkey = ("joined", joined) if joined else (k, m.cand.value)     # all parts of a split value: one question
        if vkey in by_value:
            uf.union(i, by_value[vkey])
        else:
            by_value[vkey] = i
        if k not in VALUE_ONLY_KINDS:
            by_template.setdefault((k, t), []).append(i)
    for idxs in by_template.values():
        if len(idxs) >= TEMPLATE_MIN:
            for j in idxs[1:]:
                uf.union(idxs[0], j)
    groups: dict = {}
    for i in range(len(members)):
        groups.setdefault(uf.find(i), []).append(i)
    qs = []
    for idxs in groups.values():
        rep = idxs[0]
        qs.append(Question(0, kinds[rep], members[rep], [members[i] for i in idxs], temps[rep]))
    qs.sort(key=lambda q: (-q.weight, q.rep.rel, q.rep.cand.start))
    for n, q in enumerate(qs):
        q.qid = n
    return qs
