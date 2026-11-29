"""Prompt building (semantic context) and answer parsing.

Each item shows Mellum2 what step 1 knows: file path, the enclosing section / function, a few lines around the
value, why step 1 flagged it, the decoded value if it was encoded, doc sentences that mention it, and a question
worded for the kind of value. Answers must be one line per item: `N: SECRET` or `N: SAFE`.
Anything missing or unclear is treated as SECRET by the caller (fail closed).
"""
from __future__ import annotations

import re

from preprocessing import decode as dec

INSTRUCTIONS = """You check values found in a software repository before the code is sent to an external AI service.
For each numbered item decide whether the value must be hidden (SECRET) or can stay (SAFE).

SECRET: real credentials (passwords, API keys, tokens, private keys, credentials inside URLs or connection strings);
the company's own internal hostnames, internal endpoints, private IP addresses and own server IPs;
personal data of real people (names, personal emails, phone numbers, home addresses, IBANs).
SAFE: placeholders and dummy values, examples from vendor docs, cryptographic test vectors, hashes, checksums,
ids and version strings, names of variables, keys, algorithms or test cases, public websites and other companies'
public services, role mailboxes (press@, support@), documentation IP ranges, made-up example people.

Use the surrounding lines and the docs sentences: a value that looks random is SAFE when it is a checksum or test
vector, and a plain-looking word is SECRET when it is used as a real password.
The file path alone never makes a value SAFE: real secrets are often committed in test, fixture and example files.
A password written in a comment ("login: admin / s3cr3t") or passed to a connect / login function is SECRET.
Credentials in test files count too: a value assigned to a password / token / secret / key name is SECRET when it
looks like random letters or digits (e.g. 'aliylbu', 'cvyq_ztseck', a UUID used as a token), even if it is short and
even if the file is a test. It is SAFE only when it is an obvious placeholder (test, dummy, changeme, xxx, ${VAR}) or
a real word or name used as a label (brown, ALICE_secp112r2, a key's name).
Answer with exactly one line per item and nothing else, in the form `1: SECRET` or `1: SAFE`.
"""

QUESTION = {
    "credential": "Is this value a real credential (random-looking password, key or token, also in tests) rather than an obvious placeholder, a real word or a name?",
    "prose": "Does this text reveal a real, working password or secret?",
    "host": "Is this host the company's own internal system (rather than a public website or a third-party service)?",
    "ip": "Is this IP address the company's own server or internal address (rather than a documentation example or a well-known public service address)?",
    "person": "Is this the name of a real person (rather than a role, product or an obvious made-up name like John Doe)?",
    "personal": "Is this personal data of a real person (rather than a role address or an obvious dummy like john.doe@example.com)?",
}
CONTEXT_LINES = 2
MAX_LINE = 160
SECTION_RE = re.compile(r"^\s{0,3}#{1,6}\s+(.+)$|^\s*(?:def|class|func|function|fn|sub|module|interface|struct|"
                        r"(?:public|private|protected|static|async|export)\s+[\w<>\[\], ]*?\(?)\s*([A-Za-z_][\w.]*)")


def section_of(text: str, pos: int, max_back: int = 400) -> str:
    """Nearest preceding Markdown heading or def/class/function line (up to max_back lines back)."""
    ls = text.rfind("\n", 0, pos)
    n = 0
    while ls > 0 and n < max_back:
        prev = text.rfind("\n", 0, ls)
        line = text[prev + 1:ls]
        m = SECTION_RE.match(line)
        if m and (m.group(1) or m.group(2)):
            return (m.group(1) or line.strip())[:100]
        ls, n = prev, n + 1
    return ""


def context_lines(text: str, cand) -> str:
    ls = text.rfind("\n", 0, cand.start) + 1
    start = ls
    for _ in range(CONTEXT_LINES):
        if start <= 0:
            break
        start = text.rfind("\n", 0, start - 1) + 1
    end = cand.end
    for _ in range(CONTEXT_LINES + 1):
        nxt = text.find("\n", end + 1 if end < len(text) and text[end] == "\n" else end)
        if nxt < 0:
            end = len(text)
            break
        end = nxt
    first_no = text.count("\n", 0, start) + 1
    target_no = text.count("\n", 0, cand.start) + 1
    out = []
    for i, line in enumerate(text[start:end].split("\n")):
        no = first_no + i
        if len(line) > MAX_LINE:
            if no == target_no:
                off = cand.start - ls
                line = ("…" if off > 60 else "") + line[max(0, off - 60):off + 100] + "…"
            else:
                line = line[:MAX_LINE] + "…"
        out.append(f"  {no}{'>' if no == target_no else '|'} {line}")
    return "\n".join(out)


def item_text(n: int, q, files: dict) -> str:
    c = q.rep.cand
    text = files[q.rep.rel]
    sec = section_of(text, c.start)
    value = c.value if len(c.value) <= 120 else c.value[:120] + "…"
    lines = [f"[{n}] kind: {q.kind}", f"file: {q.rep.rel}" + (f"   (section: {sec})" if sec else "")]
    if c.key:
        lines.append(f"key: {c.key[:60]}")
    lines.append(f"value: {value!r}")
    d = dec.decode_any(c.value)
    if d:
        lines.append(f"decoded ({d[0]}): {d[1][:80]!r}")
    joined = next((r[7:] for r in c.reasons if r.startswith("joined:")), None)
    if joined:
        lines.append(f"joined value (this string is one part of a value split in the code): {joined!r}")
    lines.append("flagged because: " + ", ".join(r for r in c.reasons if not r.startswith(("key:", "joined:")))[:160])
    if q.weight > 1:
        lines.append(f"(the same answer applies to {q.weight - 1} more occurrence(s) with this value or line pattern)")
    for s in q.docs[:2]:
        lines.append(f"docs say: {s}")
    lines.append("context:\n" + context_lines(text, c))
    lines.append("question: " + QUESTION.get(q.kind, QUESTION["credential"]))
    return "\n".join(lines)


def build_prompt(questions: list, files: dict) -> str:
    items = "\n\n".join(item_text(i + 1, q, files) for i, q in enumerate(questions))
    return f"{INSTRUCTIONS}\n{items}\n\nAnswers (one line per item, 1 to {len(questions)}):"


ANSWER_RE = re.compile(r"(?im)^\W*(\d+)\W{0,3}\s*(SECRET|SAFE)\b")


def parse_answers(text: str | None, n: int) -> dict[int, bool | None]:
    """-> {item_number: True (secret) / False (safe) / None (no clear answer)} for 1..n."""
    out: dict[int, bool | None] = {i: None for i in range(1, n + 1)}
    if not text:
        return out
    seen: dict[int, set] = {}
    for m in ANSWER_RE.finditer(text):
        i = int(m.group(1))
        if 1 <= i <= n:
            seen.setdefault(i, set()).add(m.group(2).upper() == "SECRET")
    for i, vals in seen.items():
        out[i] = vals.pop() if len(vals) == 1 else None     # contradicting answers -> unclear
    return out
