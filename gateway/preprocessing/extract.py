"""Step 1 of the gateway: deterministic candidate generation.

scan_file(rel, text) -> list[Cand]. Every candidate carries a span (char offsets), the value, the key it was
assigned to (if any), what kind of position it sits in, a bucket and the evidence for that bucket:

  MASK  confident enough to mask without asking Mellum2
  ASK   plausible secret; step 2 (Mellum2) should decide
  DROP  looked like a candidate but a rule says it is not a secret (kept for debugging only)
"""
from __future__ import annotations

import bisect
import html
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from . import decode as dec
from . import rules as R

# --------------------------------------------------------------------------- file families

CLIKE = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".go", ".cs", ".c", ".cc", ".cpp", ".h", ".hpp",
         ".kt", ".kts", ".scala", ".swift", ".rs", ".php", ".groovy", ".gradle", ".dart", ".vue", ".m", ".sol",
         ".fs", ".jsonc", ".json5", ".tf", ".hcl", ".proto", ".sbt"}
HASHY = {".py", ".rb", ".sh", ".bash", ".zsh", ".pl", ".pm", ".r", ".ps1", ".cmake", ".mk", ".nim", ".cr", ".ex",
         ".exs", ".jl", ".coffee", ".tcl", ".rake", ".gemspec", ".pyi", ".pyx"}
JSONY = {".json", ".ipynb", ".har", ".map"}
CONFIG = {".yml", ".yaml", ".env", ".properties", ".ini", ".cfg", ".conf", ".toml", ".cnf", ".config", ".xml",
          ".plist", ".service", ".tfvars", ".sql", ".dockerfile", ".editorconfig", ".npmrc", ".pypirc", ".netrc",
          ".pgpass", ".htpasswd", ".gitconfig"}
SHELLISH = {".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".dockerfile", ".mk", ".rake"}


# Data-like files (huge dumps, minified bundles, vendored code) produce thousands of weak candidates.
# There only strong evidence counts: MASK rules stay, and of the ASK rules only personal data, IPs and
# internal-label hosts are kept. Detected by shape, not by folder name: generated secrets often live in test/.
DATA_FILE_MIN_CHARS = 100_000
DATA_FILE_AVG_LINE = 400
DATA_FILE_PATH = re.compile(r"(?i)(?:^|/)(?:vendor|vendored|node_modules|third[_-]?party|bower_components)/|"
                            r"\.min\.(?:js|css)$|\.(?:map|lock|bundle)$|[.\-]bundle\.js$|\.chunk\.js$")
DATA_FILE_KEEP = ("pii:phone", "pii:iban", "pii:address", "pii:obfuscated", "ip:", "host:internal_label", "host:aws")
DATA_FILE_DROP_MASK = ("pii:personal_email", "pii:name")      # even MASK rules: authors' emails in data dumps


def is_data_file(rel: str, text: str) -> bool:
    if DATA_FILE_PATH.search(rel.replace("\\", "/")):
        return True
    if len(text) >= DATA_FILE_MIN_CHARS:
        return True
    lines = text.count("\n") + 1
    return len(text) >= 20_000 and len(text) / lines >= DATA_FILE_AVG_LINE


def family(rel: str) -> str:
    p = PurePosixPath(rel.replace("\\", "/"))
    ext = p.suffix.lower()
    name = p.name.lower()
    if ext in CLIKE:
        return "clike"
    if ext in HASHY:
        return "hashy"
    if ext in JSONY:
        return "json"
    if ext in CONFIG or name.startswith((".env", "dockerfile", "makefile")) or name in {"hosts", "config"}:
        return "config"
    return "text"     # md, txt, rst, log, http, csv, html, files without extension ...


# --------------------------------------------------------------------------- candidates

@dataclass
class Cand:
    start: int
    end: int
    value: str
    bucket: str
    reasons: list = field(default_factory=list)
    key: str = ""
    kind: str = ""

    def as_dict(self, text: str):
        ls = text.rfind("\n", 0, self.start) + 1
        le = text.find("\n", self.end)
        return {"start": self.start, "end": self.end, "value": self.value[:200], "bucket": self.bucket,
                "reasons": self.reasons, "key": self.key, "kind": self.kind,
                "line_no": text.count("\n", 0, self.start) + 1,
                "line": text[ls:le if le >= 0 else None].strip()[:240]}


BUCKET_RANK = {"MASK": 3, "ASK": 2, "DROP": 1}


# --------------------------------------------------------------------------- tokenizers

CLIKE_TOK = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|`(?:\\.|[^`\\])*`', re.S)
HASHY_TOK = re.compile(r'#[^\n]*|"""(?:\\.|[^\\])*?"""|\'\'\'(?:\\.|[^\\])*?\'\'\'|"(?:\\.|[^"\\\n])*"|'
                       r'\'(?:\\.|[^\'\\\n])*\'', re.S)
JSON_TOK = re.compile(r'"(?:\\.|[^"\\\n])*"')
# quoted strings in config / text files, only where a value can start (avoids apostrophes in prose)
TEXT_STR = re.compile(r'(?:(?<=[=:,(\[{])|(?<=[=:,(\[{]\s)|(?<=^)|(?<=\s\s))("(?:\\.|[^"\\\n]){1,400}"|\'(?:\\.|[^\'\\\n]){1,400}\')', re.M)


def tokenize(text: str, fam: str):
    """-> (literals, comments). literal = (content_start, content_end, quote_len); comment = (start, end)."""
    lits, comments = [], []
    if fam in ("clike", "hashy"):
        tok = CLIKE_TOK if fam == "clike" else HASHY_TOK
        for m in tok.finditer(text):
            t = m.group(0)
            if t.startswith(("//", "/*", "#")):
                comments.append(m.span())
            else:
                q = 3 if t[:3] in ('"""', "'''") else 1
                lits.append((m.start() + q, m.end() - q, q))
    elif fam == "json":
        for m in JSON_TOK.finditer(text):
            lits.append((m.start() + 1, m.end() - 1, 1))
    else:
        for m in TEXT_STR.finditer(text):
            lits.append((m.start(1) + 1, m.end(1) - 1, 1))
        if fam == "config":
            for m in re.finditer(r"(?m)(?:^|\s)[#;][^\n]*|<!--.*?-->", text, re.S):
                comments.append(m.span())
        else:
            comments.append((0, len(text)))       # prose files: everything is "comment"
    return lits, comments


# --------------------------------------------------------------------------- left-context analysis

INDEX_LOOKUP = re.compile(r"[\w\])]\s*\[\s*$")
ENV_LOOKUP = re.compile(r"(?i)(?:getenv|environ\.get|environ\.setdefault|env\.get|getEnv|GetEnvironmentVariable|"
                        r"ENV\.fetch|getProperty|getString|getSecret|Getenv|LookupEnv|get_env|env|"
                        r"config\.get|settings\.get|secrets\.get|getConfig|getValue|GetValue|GetSection|"
                        r"getParameter|getHeader|get_header|headers\.get|cookies\.get|args\.get|form\.get|"
                        r"request\.\w+\.get|params\.get|query\.get)\s*\(\s*$")
ENV_DEFAULT = re.compile(r"(?i)(?:getenv|environ\.get|env\.get|ENV\.fetch|getProperty|Getenv|get_env|getEnv|env|"
                         r"config\.get|settings\.get|getValue)\s*\(\s*([\"'])([^\"'\n]*)\1\s*,\s*$")
OR_DEFAULT = re.compile(r"(?:\bor|\|\||\?\?|\?:)\s*$")
KV_LEFT = re.compile(r"(?P<key>[A-Za-z_$@][\w$@.\-]*|\"[^\"\n]{1,100}\"|'[^'\n]{1,100}')\s*\]?\s*"
                     r"(?P<op>:=|=>|\?\?=|\|\|=|=|:|<-)\s*$")
TARGET = re.compile(r"^\s*(?:[\w<>\[\]?,]+\s+)*?(?P<key>\"[^\"\n]+\"|'[^'\n]+'|[A-Za-z_$][\w.$]*)\s*\]?\s*"
                    r"(?::=|=(?!=)|:)")
COMPOSITE_KEY = re.compile(r"(?P<key>\"[^\"\n]{1,80}\"|'[^'\n]{1,80}'|[A-Za-z_][\w.\-]*)\s*(?::|=|=>)\s*"
                           r"(?:\[\]\s*)?[A-Za-z_][\w.\[\]]*\s*[\[{(]\s*$|"
                           r"(?P<key2>[A-Za-z_][\w.\-]*)\s*(?::|=)\s*[\[(]\s*$")
USERNAME_LIKE = re.compile(r"^[a-z][a-z0-9_.\-]{1,30}$")
NOT_A_PASSWORD = {"required", "missing", "invalid", "empty", "optional", "correct", "incorrect", "wrong", "valid",
                  "expired", "stored", "used", "needed", "changed", "reset", "enabled", "disabled", "generated",
                  "hashed", "encrypted", "provided", "configured", "supplied", "displayed", "shown", "hidden",
                  "visible", "mandatory", "unknown", "available", "unavailable", "correctly", "different",
                  "defined", "undefined", "present", "absent", "too", "not", "the", "your", "this", "that", "always",
                  "never", "only", "also", "being", "still", "then", "used.", "long", "short", "weak", "strong"}
CONN_CALLEE_STRICT = re.compile(r"(?i)(?:^|[._])(?:open_?conn\w*|connect\w*|login|log_?in|logon|sign_?in|"
                                r"authenticate|basic_?auth|set_?password|create_?user|add_?user|new_?user)$")


def strip_quotes(k: str) -> str:
    return k[1:-1] if len(k) >= 2 and k[0] in "\"'" and k[-1] == k[0] else k


def left_context(text: str, ls: int, start: int, q: int):
    """Look at the text left of a string literal on its line -> dict(kind, key, callee, argpos, sib)."""
    left = text[max(ls, start - q - 160): start - q]
    line_left = text[max(ls, start - q - 160):start - q]
    ctx = {"kind": "bare", "key": "", "callee": "", "argpos": 0, "sib": ""}
    stripped = left.rstrip()
    last = stripped[-1:]
    # cheap dispatch on the last character: each end-anchored regex only runs where it can match
    if last == "[" and INDEX_LOOKUP.search(left) or last == "(" and ENV_LOOKUP.search(left):
        ctx["kind"] = "lookup"
        return ctx
    if last == ",":
        m = ENV_DEFAULT.search(left)
        if m:
            t = TARGET.match(line_left)
            ctx.update(kind="default", key=" ".join(x for x in (strip_quotes(t.group("key")) if t else "", m.group(2)) if x))
            return ctx
    if last in ("r", "|", "?", ":") and OR_DEFAULT.search(left):
        t = TARGET.match(line_left)
        ctx.update(kind="default", key=strip_quotes(t.group("key")) if t else "")
        return ctx
    if last in ("=", ":", ">", "-"):
        m = KV_LEFT.search(left[-120:])
        if m:
            before = left[-120:][:m.start("op")].rstrip()
            if not before.endswith(("=", "!", "<", ">")):
                ctx.update(kind="kv", key=strip_quotes(m.group("key")))
                return ctx
    if stripped.endswith(("+", ".")) and not stripped.endswith(".."):
        ctx["kind"] = "concat"
        return ctx
    m = COMPOSITE_KEY.search(left[-160:])
    if m:
        ctx.update(kind="kv", key=strip_quotes(m.group("key") or m.group("key2")))
        return ctx
    if stripped.endswith(("(", ",", "[", "{")):
        # walk back to the unmatched opening bracket to find callee and position
        depth, pos, commas = 0, len(left) - 1, 0
        while pos >= 0:
            c = left[pos]
            if c in ")]}":
                depth += 1
            elif c in "([{":
                if depth == 0:
                    break
                depth -= 1
            elif c == "," and depth == 0:
                commas += 1
            pos -= 1
        head = left[:pos].rstrip() if pos > 0 else ""
        j = len(head)
        while j > 0 and (head[j - 1].isalnum() or head[j - 1] in "_."):
            j -= 1
        callee = head[j:] or None
        sib = re.findall(r"[\"']([^\"'\n]{1,300})[\"']", left[pos + 1:]) if pos >= 0 else []
        ctx.update(kind="arg", callee=callee or "", argpos=commas, sib=sib[-1] if sib else "")
    return ctx


# --------------------------------------------------------------------------- value classification

HOST_VALUE = re.compile(r"(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\.?", re.I)
IP_VALUE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?")
EMAIL_VALUE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}")
AUTH_SCHEME = re.compile(r"^(?:Basic|Bearer|Token|token|bearer|Digest)\s+\S{8,}$")


def judge_decoded(d: str, ks: str) -> str | None:
    if R.known_prefix(d) or JWT_RE.fullmatch(d):
        return "secret"
    if R.CURSOR_RE.match(d):
        return "cursor"
    if d.count(":") == 1 and re.fullmatch(r"[\w.@\-]{1,64}:\S{3,128}", d) and not d.split(":")[1].isdigit():
        return "secret"           # user:password
    if R.looks_random(d):
        return "secret"
    if ks in ("strong", "weak") and R.looks_password(d):
        return "secret"
    if ks == "strong" and len(d) >= 4 and not re.search(r"\s", d) and not R.is_placeholder(d):
        return "secret"
    return "harmless"


def classify_value(v: str, key: str = "", kind: str = "bare", line: str = "", callee: str = "", argpos: int = 0,
                   sib: str = "", ctx_file: bool = False):
    """-> (bucket, [reasons]) or None when the value is not a candidate at all."""
    s = v.strip()
    if len(s) < 3 or kind == "lookup":
        return None
    ks, words = R.key_strength(key)
    if s in R.KNOWN_EXAMPLES or "EXAMPLE" in s:
        return "DROP", ["known_example"]
    kp = R.known_prefix(s)
    if kp:
        m = R.KNOWN_PREFIX_RE.search(s)
        if m and m.end() - m.start() >= 0.8 * len(s):
            return "MASK", [f"prefix:{kp}"]
    if "://" in s or AUTH_SCHEME.match(s):
        return None                      # handled by the URL / auth-header finders
    if R.is_placeholder(s):
        return "DROP", ["placeholder"]
    if ks == "meta":
        return "DROP", [f"key_meta:{key}"]
    if key and s.lower() in key.lower():
        return "DROP", ["value_echoes_key_name"]
    ds = R.drop_shape(s, ks)
    if ds:
        return "DROP", [ds]
    if s.startswith("eyJ"):
        j = dec.jwt(s)
        if j:
            return ("DROP", ["jwt_sample"]) if dec.jwt_is_sample(j[1]) else ("MASK", ["jwt"])
    d = dec.decode_any(s)
    if d:
        verdict = judge_decoded(d[1], ks)
        if verdict == "secret":
            return "MASK", [f"decoded:{d[0]}", f"key:{ks}"]
        if verdict == "cursor" or verdict == "harmless" and ks != "strong":
            return "DROP", [f"decoded_harmless:{d[0]}"]
    if IP_VALUE.fullmatch(s):
        r = R.classify_ip(s, line + (" server" if ctx_file else ""))
        return (r[0], [r[1]]) if r else None
    if EMAIL_VALUE.fullmatch(s):
        r = R.classify_email(s)
        return (r[0], [r[1]]) if r else None
    if HOST_VALUE.fullmatch(s) and s.rstrip(".").rsplit(".", 1)[-1].lower() in R.TLDS and not re.search(r"\.(?:py|js|ts|go|rb|java|json|ya?ml|md|txt|html?|css|xml|"
                                                  r"sh|cfg|conf|ini|toml|lock|png|jpe?g|gif|svg|exe|dll|so|log)$", s, re.I):
        r = R.classify_host(s, context=ctx_file or ks == "host" or bool(HOST_CONTEXT.search(line)))
        if r:
            return r[0], [r[1], f"key:{ks}"]
        if (ks == "host" or ctx_file) and not R.is_public_host(s) and s.count(".") >= 1 and s.split(".")[-1].lower() in R.TLDS:
            return "ASK", ["host:under_host_key" if ks == "host" else "host:context_file"]
        return None
    if ks in ("never", "host"):
        return None
    spaces = bool(re.search(r"\s", s))
    if ks == "strong":
        if spaces:
            return ("ASK", ["strong_key", "has_spaces"]) if len(s.split()) <= 4 and not re.search(r"(?i)\btest\b", s) else None
        if R.echoes_key(s):
            return "DROP", ["echoes_key"]
        if len(s) > 400:
            return "MASK", ["strong_key", "long_blob"]
        if R.UUID_RE.match(s):
            return "MASK", ["strong_key", "uuid_token"]            # 3. a UUID assigned to a token / password key
        if R.gibberish(s) and not R.is_placeholder(s):
            return "MASK", ["strong_key", "random_letters"]        # 2. 'cgbtelejy' under a password key
        if re.fullmatch(r"[A-Za-z]+", s) and len(s) < 12 or len(s) <= 4:
            return "ASK", ["strong_key", "single_word"]
        if s.isdigit() or R.identifier_shaped(s) or R.SNAKE_WORDS_RE.match(s) or R.name_like(s):
            return "ASK", ["strong_key", "identifier_shaped"]
        return "MASK", ["strong_key"]
    if ks == "weak":
        if R.looks_random(s):
            return "MASK", ["weak_key", "random"]
        if dec.b64_is_binary(s) and len(s) >= 20:
            return "MASK", ["weak_key", "binary_b64"]
        return None
    # no credential word in the key: only positions that are typical for credentials
    if kind == "arg" and argpos >= 1 and CONN_CALLEE_STRICT.search(callee or "") and not spaces and len(s) >= 4 \
            and not R.echoes_key(s) and (argpos == 1 or USERNAME_LIKE.match(sib or "")):
        return "ASK", [f"conn_arg:{callee}#{argpos}"]
    if kind == "arg" and sib and ("://" in sib or HOST_VALUE.fullmatch(sib)) and R.looks_random(s):
        return "MASK", ["endpoint_token_pair"]
    return None


# --------------------------------------------------------------------------- text finders

URL_RE = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.\-]{1,15}://[^\s\"'<>`\\)\]}|^]+")
AUTHORITY_RE = re.compile(r"(?P<userinfo>[^/?#\s]*@)?(?P<host>\[[^\]]+\]|[^:/?#\s@]+)(?::(?P<port>\d+))?")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")
AUTH_RE = re.compile(r"\b(?P<scheme>Basic|Bearer|Token|bearer|basic)\s+(?P<tok>[A-Za-z0-9+/=_\-.~]{6,})")
COOKIE_LINE = re.compile(r"(?im)^[^\n]*\b(?:Set-)?Cookie\s*[:=][^\n]*$")
COOKIE_PAIR = re.compile(r"(?P<name>[\w.\-]+)=(?P<val>[^;\s\"',]+)")
SESSION_NAMES = re.compile(r"(?i)sess|sid$|^sid|auth|token|remember|jwt|connect\.sid|jsession|phpsess|login")
FAKE_NAME = re.compile(r"(?i)invalid|fake|dummy|example|sample|bad_|_bad|malformed|corrupt|broken|wrong")
PEM_RE = re.compile(r"-----BEGIN (?P<kind>[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?)-----(?P<body>.*?)(?:-----END|\Z)", re.S)
B64_RUN = re.compile(r"[A-Za-z0-9+/=]{16,}")
EMAIL_RE = re.compile(r"(?<![\w.+\-])[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,24}\b")
OBF_EMAIL_RE = re.compile(r"(?i)\b[\w.+\-]+\s*(?:\[at\]|\(at\)|\{at\}|<at>)\s*[\w\-]+(?:\s*(?:\[dot\]|\(dot\)|\{dot\}|<dot>)\s*[\w\-]+)+")
PHONE_RE = re.compile(r"(?<![\w+])\+\d{1,3}(?:[ \-.]?\(?\d{1,5}\)?){2,5}(?![\w])")
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b")
IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\w]|\.\d)")
HOST_RE = re.compile(r"(?<![\w.@/\-])(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w\-]|\.[a-z0-9])")
VERSION_LEFT = re.compile(r"(?i)\b(?:version|ver|v)\s*[=:]?\s*$")
HOST_CONTEXT = re.compile(r"(?i)\b(?:rsync|ssh|scp|sftp|mysql|psql|redis-cli|mongo|ping|host|hosts|server|servers|"
                          r"queue|db|database|backup|mirror|our|internal|vpn|jump|bastion|smtp|mx|cluster|node|"
                          r"proxy|upstream|endpoint|replica|primary|connect|dns)\b")
CONTEXT_FILE = re.compile(r"(?i)(?:^|/)(?:hosts?|inventory|infra\w*|network\w*|servers?|nodes?|ansible|terraform|"
                          r"topology|environments?|deploy\w*|ops|runbook\w*|oncall|on-call|contacts?|customers?|"
                          r"users?|employees?|team|staff|people)(?:[./_\-]|$)")
CSV_PII_FILE = re.compile(r"(?i)\.(?:csv|tsv)$")
CONFIG_LINE = re.compile(r"(?m)^(?P<lead>[ \t]*(?:-[ \t]+)?(?:export[ \t]+|set[ \t]+|ENV[ \t]+|ARG[ \t]+)?)"
                         r"(?P<key>[A-Za-z_][\w.\-/]*|\"[^\"\n]+\"|'[^'\n]+')[ \t]*(?P<op>[:=])[ \t]*"
                         r"(?P<val>[^\n]*?)[ \t]*$")
INLINE_KV = re.compile(r"(?<![\w/.\-])(?P<key>[A-Za-z_][\w.\-]{1,60})=(?P<val>[^\s\"'`&;|,)<>\]]{1,300})")
NESTED_QUOTED_KV = re.compile(r"(?<![\w.])(?P<key>[A-Za-z_][\w.\-]{1,60})\s*[=:]\s*\\?[\"'](?P<val>[^\"'\\\n]{3,300})\\?[\"']")
MD_TABLE_ROW = re.compile(r"(?m)^\|\s*`?(?P<key>[A-Za-z_][\w.\-]{1,80})`?\s*\|(?P<rest>[^\n]*)$")
XML_TAG = re.compile(r"<(?P<key>[A-Za-z_][\w.\-:]*)>(?P<val>[^<\n]{3,300})</(?P=key)>")
# passwords written in prose / comments
P_USERPW = re.compile(r"(?i)(?:login|log in|logon|credentials?|creds|account|user(?:name)?|sign[ -]?in|admin|"
                      r"password)\b[^\n]{0,60}?[`'\"]?(?P<user>[\w.@\-]{2,40})[`'\"]?\s*(?:/|\bwith\b|\bpw\b|:)\s*"
                      r"[`'\"]?(?P<pw>[^\s`'\",;)]{4,64})")
P_SLASH = re.compile(r"[`'\"]?(?P<user>[\w.@\-]{2,40})[`'\"]?\s+/\s+[`'\"]?(?P<pw>[^\s`'\",;)]{4,64})")
LOGIN_LINE = re.compile(r"(?i)log ?in|logon|sign ?in|password|passwort|credential|creds|account|admin|user")
P_STILL = re.compile(r"(?i)\b(?:login|password|passwort|passcode|pass|pin|code|key|secret|token|phrase|passwd|pw|"
                     r"sesame|vault|unlock|credentials?|word)\b(?:[ \t]+[\w\-]+){0,4}?[ \t]*(?:\bis\b|\bwas\b|\bstill\b|"
                     r"\bstays\b|\bremains\b|=|:|->|=>)[ \t]*(?:still[ \t]+)?[`'\"]?(?P<pw>[^\s`'\",;)]{4,256})")


class FileScan:
    def __init__(self, rel: str, text: str):
        self.rel, self.text = rel, text
        self.fam = family(rel)
        self.cands: list[Cand] = []
        self.ctx_file = bool(CONTEXT_FILE.search(rel))
        self.data_file = is_data_file(rel, text)
        self.lits, self.comments = tokenize(text, self.fam)
        self.lit_index = [(s, e) for s, e, _ in self.lits]
        self.nl = [i for i, c in enumerate(text) if c == "\n"] if len(text) < 50_000_000 else []
        self.region_starts = sorted(self.lit_index + list(self.comments))

    # helpers ---------------------------------------------------------------
    def line_of(self, pos: int):
        i = bisect.bisect_left(self.nl, pos)
        ls = self.nl[i - 1] + 1 if i > 0 else 0
        le = self.nl[i] if i < len(self.nl) else len(self.text)
        return ls, le

    def line_text(self, pos: int, width: int = 300) -> str:
        """The line around pos, cut to +-width chars (minified files have megabyte-long lines)."""
        ls, le = self.line_of(pos)
        return self.text[max(ls, pos - width):min(le, pos + width)]

    def add(self, s: int, e: int, bucket: str, reasons, key: str = "", kind: str = ""):
        if e <= s:
            return
        v = self.text[s:e]
        if "\n" in v:
            return
        reasons = list(reasons)
        if self.data_file and (bucket == "ASK" and not any(r.startswith(DATA_FILE_KEEP) for r in reasons)
                               or bucket == "MASK" and any(r.startswith(DATA_FILE_DROP_MASK) for r in reasons)):
            bucket = "DROP"                       # weak evidence in a data-like file: not worth a question
            reasons.append("data_file")
        self.cands.append(Cand(s, e, v, bucket, reasons, key, kind))

    def in_code_region(self, pos: int) -> bool:
        """True when pos is inside a literal or a comment (for code files bare hosts only count there)."""
        if self.fam in ("text", "config"):
            return True
        i = bisect.bisect_right(self.region_starts, (pos, float("inf"))) - 1
        return i >= 0 and self.region_starts[i][0] <= pos < self.region_starts[i][1]

    # 1. string literals ------------------------------------------------------
    def literals(self):
        text = self.text
        for s, e, q in self.lits:
            v = text[s:e]
            if not v or "\n" in v:
                continue      # multi-line literals are scanned as prose / PEM
            ls, le = self.line_of(s)
            ctx = left_context(text, ls, s, q)
            line = text[max(ls, s - 300):min(le, e + 300)]
            res = classify_value(v, ctx["key"], ctx["kind"], line, ctx["callee"], ctx["argpos"], ctx["sib"],
                                 self.ctx_file)
            if res:
                self.add(s, e, res[0], res[1], ctx["key"], ctx["kind"])
            # charcodes inside a literal are rare; charcodes calls are handled in finders

    # 2. unquoted config values ----------------------------------------------
    def config_lines(self):
        if self.fam not in ("config", "text"):
            return
        text = self.text
        for m in CONFIG_LINE.finditer(text):
            val = m.group("val")
            if not val or val[0] in "\"'{[&*|>!`(" or val.startswith("<<"):
                continue
            vs = m.start("val")
            cut = re.search(r"\s[#;]", val)
            if cut:
                val = val[:cut.start()]
            val = val.rstrip()
            if not val:
                continue
            key = strip_quotes(m.group("key"))
            if m.group("op") == ":" and " " in key:
                continue
            line = m.group(0)
            res = classify_value(val, key, "kv", line, ctx_file=self.ctx_file)
            if res:
                self.add(vs, vs + len(val), res[0], res[1], key, "config")
        for m in XML_TAG.finditer(text):
            res = classify_value(m.group("val"), m.group("key"), "kv", self.line_text(m.start()), ctx_file=self.ctx_file)
            if res:
                self.add(m.start("val"), m.end("val"), res[0], res[1], m.group("key"), "xml")

    def embedded(self):
        """A: config lines inside multi-line string literals of code files (YAML / .env / JSON in raw strings).
        B: KEY=VALUE pairs nested inside single-line literals ("API_KEY=punto_811p... tsx seed.ts", conn strings).
        C: markdown table rows whose first cell is a key: | global.seed.apiKey | string | `"value"` |"""
        text = self.text
        if self.fam in ("clike", "hashy", "json"):
            for s, e, q in self.lits:
                body = text[s:e]
                if "\n" in body:
                    for m in CONFIG_LINE.finditer(body):
                        val = m.group("val").strip()
                        if not val:
                            continue
                        vs = s + m.start("val") + (len(m.group("val")) - len(m.group("val").lstrip()))
                        if val[0] in "\"'" and len(val) >= 2 and val[-1] == val[0]:
                            val, vs = val[1:-1], vs + 1
                        elif val[0] in "{[&*|>!`(\"'":
                            continue
                        val = re.split(r"\s[#;]", val)[0].rstrip().rstrip(",")
                        res = classify_value(val, strip_quotes(m.group("key")), "kv", m.group(0), ctx_file=self.ctx_file)
                        if res:
                            self.add(vs, vs + len(val), res[0], res[1] + ["embedded_config"], m.group("key"), "embedded")
                elif "=" in body and len(body) < 2000:
                    for m in NESTED_QUOTED_KV.finditer(body):
                        res = classify_value(m.group("val"), m.group("key"), "kv", body)
                        if res and res[0] != "DROP":
                            self.add(s + m.start("val"), s + m.end("val"), res[0], res[1] + ["nested_kv"], m.group("key"), "nested")
                    for m in INLINE_KV.finditer(body):
                        val = m.group("val")
                        res = classify_value(val, m.group("key"), "kv", body)
                        if res and res[0] != "DROP":
                            self.add(s + m.start("val"), s + m.end("val"), res[0], res[1] + ["nested_kv"], m.group("key"), "nested")
        if self.fam == "text":
            for m in MD_TABLE_ROW.finditer(text):
                key = m.group("key")
                for vm in re.finditer(r"`\"?(?P<v>[^`\"|\n]{3,300})\"?`", m.group("rest")):
                    res = classify_value(vm.group("v"), key, "kv", m.group(0), ctx_file=self.ctx_file)
                    if res:
                        st = m.start("rest") + vm.start("v")
                        self.add(st, st + len(vm.group("v")), res[0], res[1] + ["md_table"], key, "md_table")

    def inline_kv(self):
        if self.fam not in ("config", "text") and PurePosixPath(self.rel).suffix.lower() not in SHELLISH:
            return
        for m in INLINE_KV.finditer(self.text):
            val = m.group("val")
            res = classify_value(val, m.group("key"), "kv", self.line_text(m.start()), ctx_file=self.ctx_file)
            if res:
                self.add(m.start("val"), m.end("val"), res[0], res[1], m.group("key"), "inline_kv")

    # 3. structured finders --------------------------------------------------
    def urls(self):
        text = self.text
        for m in URL_RE.finditer(text):
            url = m.group(0).rstrip(".,;:")
            base = m.start()
            after = url.find("://") + 3
            a = AUTHORITY_RE.match(url, after)
            if not a:
                continue
            ui = a.group("userinfo")
            if ui:
                ui_s = base + a.start("userinfo")
                body = ui[:-1]
                if ":" in body:
                    user, pw = body.split(":", 1)
                    ps = ui_s + len(user) + 1
                    if pw and not R.is_placeholder(pw) and not re.match(r"^[$%{<*]", pw):
                        self.add(ps, ps + len(pw), "MASK", ["url_password"], "url", "url")
                elif R.looks_random(body):
                    self.add(ui_s, ui_s + len(body), "MASK", ["url_token_user"], "url", "url")
            host = a.group("host")
            hs = base + a.start("host")
            line = self.line_text(base)
            if IP_VALUE.fullmatch(host):
                r = R.classify_ip(host, line)
            else:
                r = R.classify_host(host, context=self.ctx_file or bool(HOST_CONTEXT.search(line)))
            if r:
                self.add(hs, hs + len(host), r[0], [r[1], "in_url"], "url", "url_host")
            q = url.find("?", a.end())
            if q >= 0 and re.search(r"(?i)[?&]X-Amz-(?:Credential|Signature)=", url) and not r:
                self.add(hs, hs + len(host), "MASK", ["host:s3_presigned", "in_url"], "url", "url_host")
            if q >= 0:
                qs = url[q + 1:].split("#")[0]
                pos = base + q + 1
                for part in re.split(r"(&amp;|&|;)", qs):
                    if part in ("&amp;", "&", ";"):
                        pos += len(part)
                        continue
                    if "=" in part:
                        k, v = part.split("=", 1)
                        vs = pos + len(k) + 1
                        vv = html.unescape(v)
                        res = classify_value(vv, k, "kv", line)
                        if res and res[0] != "DROP" and vv == v:
                            self.add(vs, vs + len(v), res[0], res[1] + ["url_query"], k, "url_query")
                    pos += len(part)

    def tokens(self):
        text = self.text
        for m in R.KNOWN_PREFIX_RE.finditer(text):
            v = m.group(0)
            if v not in R.KNOWN_EXAMPLES and "EXAMPLE" not in v:
                self.add(m.start(), m.end(), "MASK", [f"prefix:{m.lastgroup}"], "", "token")
        for m in JWT_RE.finditer(text):
            j = dec.jwt(m.group(0))
            if j and dec.jwt_is_sample(j[1]):
                self.add(m.start(), m.end(), "DROP", ["jwt_sample"], "", "jwt")
            else:
                self.add(m.start(), m.end(), "MASK", ["jwt"], "", "jwt")
        for m in AUTH_RE.finditer(text):
            tok = m.group("tok")
            if tok.startswith("eyJ") and JWT_RE.fullmatch(tok) or R.is_placeholder(tok) or tok in R.KNOWN_EXAMPLES \
                    or R.char_classes(tok) < 2:
                continue
            if len(tok) < 12 and not (m.group("scheme").lower() == "basic" and dec.b64(tok) is not None
                                      or re.search(r"\d", tok) and R.char_classes(tok) >= 3):
                continue
            if re.fullmatch(r"[A-Za-z]+", tok) or R.SNAKE_WORDS_RE.match(tok) or R.echoes_key(tok) \
                    or R.identifier_shaped(tok) and not R.looks_random(tok):
                continue                                  # "Bearer authentication", "Basic login_and_password_removed"
            reasons = [f"auth_header:{m.group('scheme').lower()}"]
            d = dec.b64(tok)
            if d and ":" in d:
                reasons.append("decodes_user:pass")
            self.add(m.start("tok"), m.end("tok"), "MASK", reasons, "authorization", "header")
        for lm in COOKIE_LINE.finditer(text):
            for m in COOKIE_PAIR.finditer(lm.group(0)):
                name, val = m.group("name"), m.group("val")
                if SESSION_NAMES.search(name) and len(val) >= 8 and not R.is_placeholder(val):
                    s = lm.start() + m.start("val")
                    self.add(s, s + len(val), "MASK", ["cookie_session"], name, "cookie")

    def pem(self):
        for m in PEM_RE.finditer(self.text):
            bs = m.start("body")
            body = m.group("body")
            # explicitly fake keys: '-----BEGIN RSA PRIVATE KEY----- fake', INVALID_PRIVATE_KEY = "..."
            head_tail = re.match(r"[ \t]*([A-Za-z][^\n\\\"']{0,40})", body)
            ls = self.text.rfind("\n", 0, m.start()) + 1
            owner = self.text[max(ls, m.start() - 120):m.start()]
            if head_tail and head_tail.group(1).strip() or FAKE_NAME.search(owner):
                continue
            if not self.text.startswith("-----END", m.end("body")):
                # no END marker: the key ends at the first line without key material
                kept = []
                for ln in body.split("\n")[1:] if body.startswith("\n") else body.split("\n"):
                    if not re.search(r"[A-Za-z0-9+/=]{16,}", ln):
                        break
                    kept.append(ln)
                body = "\n" * body.startswith("\n") + "\n".join(kept)
            for r in re.finditer(r"(?:\\n|\\r)?(?P<run>[A-Za-z0-9+/=]{16,})", body):
                run = r.group("run")
                if run.startswith(("Proc", "DEK")):
                    continue
                self.add(bs + r.start("run"), bs + r.end("run"), "MASK", ["pem_private_key"], "", "pem")

    def charcodes(self):
        for m in dec.CHARCODES_RE.finditer(self.text):
            d = dec.charcodes(m.group("nums"))
            if d is None:
                continue
            ls, _ = self.line_of(m.start())
            t = TARGET.match(self.text[max(ls, m.start() - 200):m.start()])
            key = strip_quotes(t.group("key")) if t else ""
            ks, _ = R.key_strength(key)
            if R.known_prefix(d) or R.looks_random(d) or (ks in ("strong", "weak") and R.looks_password(d)) \
                    or ks == "strong" and re.fullmatch(r"\S{6,}", d) and not R.is_placeholder(d):
                self.add(m.start("nums"), m.end("nums"), "MASK", ["charcodes", f"decoded:{d[:12]}…"], key, "charcodes")
            else:
                self.add(m.start("nums"), m.end("nums"), "DROP", ["charcodes_harmless"], key, "charcodes")

    def pii(self):
        text = self.text
        csv = bool(CSV_PII_FILE.search(self.rel))
        pii_lines = set()
        for m in EMAIL_RE.finditer(text):
            addr = m.group(0)
            if text[max(0, m.start() - 3):m.start()] == "://":
                continue
            r = R.classify_email(addr)
            if r:
                self.add(m.start(), m.end(), r[0], [r[1]], "", "email")
                pii_lines.add(self.line_of(m.start())[0])
            dom = addr.rpartition("@")[2]
            if dom.count(".") >= 1 and not r:
                hr = R.classify_host(dom, context=bool(HOST_CONTEXT.search(self.line_text(m.start()))))
                if not hr and HOST_CONTEXT.search(self.line_text(m.start())) and not R.is_public_host(dom) \
                        and R.classify_email(addr) is None and addr.split("@")[0].lower() in R.ROLE_MAILBOXES | {"backup", "deploy", "root", "git", "ubuntu", "ec2-user", "admin"}:
                    hr = ("ASK", "host:ssh_target")
                if hr:
                    ds = m.end() - len(dom)
                    self.add(ds, m.end(), hr[0], [hr[1], "email_domain"], "", "host")
        for m in OBF_EMAIL_RE.finditer(text):
            self.add(m.start(), m.end(), "MASK", ["pii:obfuscated_email"], "", "email")
            pii_lines.add(self.line_of(m.start())[0])
        for m in PHONE_RE.finditer(text):
            p = m.group(0).rstrip(" -.")
            digits = re.sub(r"\D", "", p)
            if 9 <= len(digits) <= 15 and not R.phone_fictional(p) and (self.fam in ("text", "config") or self.in_code_region(m.start())):
                self.add(m.start(), m.start() + len(p), "ASK", ["pii:phone"], "", "phone")
                pii_lines.add(self.line_of(m.start())[0])
        for m in IBAN_RE.finditer(text):
            v = m.group(0)
            before = text[max(0, m.start() - 40):m.start()].lower()
            shape = re.fullmatch(r"[A-Z]{2}\d{2}[0-9 ]{12,30}|[A-Z]{2}\d{2}[A-Z0-9 ]{12,30}", v) and sum(ch.isdigit() for ch in v) >= 14
            if (R.iban_ok(v) or shape) and v.replace(" ", "") not in R.KNOWN_EXAMPLES and "example" not in before \
                    and "sample" not in before:
                self.add(m.start(), m.end(), "MASK", ["pii:iban"], "", "iban")
                pii_lines.add(self.line_of(m.start())[0])
        for m in R.ADDRESS_RE.finditer(text):
            if re.match(r"\W{0,3}\s*(?:office|headquarters|hq|reception|campus)\b", text[m.end():m.end() + 20], re.I):
                continue
            self.add(m.start(), m.end(), "MASK", ["pii:address"], "", "address")
            pii_lines.add(self.line_of(m.start())[0])
        if self.fam in ("text", "config") or csv:
            for m in R.NAME_RE.finditer(text):
                if m.group(1).lower() not in R.FIRST_NAMES:
                    continue
                ls = self.line_of(m.start())[0]
                if ls in pii_lines or csv and EMAIL_RE.search(self.line_text(m.start())):
                    self.add(m.start(), m.end(), "MASK", ["pii:name_next_to_contact"], "", "name")

    def ips(self):
        text = self.text
        for m in IP_RE.finditer(text):
            v = m.group(0)
            if any(int(o) > 255 for o in v.split("/")[0].split(".")):
                continue
            ls, le = self.line_of(m.start())
            if VERSION_LEFT.search(text[max(ls, m.start() - 12):m.start()]):
                continue
            if self.fam not in ("text", "config") and not self.in_code_region(m.start()):
                continue
            line = self.line_text(m.start())
            r = R.classify_ip(v, line + (" server" if self.ctx_file else ""))
            if r:
                self.add(m.start(), m.end(), r[0], [r[1]], "", "ip")

    def hosts(self):
        text = self.text
        for m in HOST_RE.finditer(text):
            h = m.group(0)
            labels = h.split(".")
            if labels[0] in R.TLDS or labels[-1] not in R.TLDS:
                continue                       # reverse-DNS package names (com.example.app), unknown TLDs
            if not self.in_code_region(m.start()):
                continue
            if re.search(r"\.(?:py|js|ts|go|rb|md|sh|txt|json|ya?ml|html?|css|xml|php|java|cs|cpp|rs)$", h):
                continue
            r = R.classify_host(h, context=self.ctx_file or bool(HOST_CONTEXT.search(self.line_text(m.start()))))
            if r:
                self.add(m.start(), m.end(), r[0], [r[1]], "", "host")

    # 4. prose / comment passwords ------------------------------------------
    def prose(self):
        text = self.text
        regions = list(self.comments)
        for s, e, q in self.lits:          # multi-line literals (docstrings, raw strings) count as prose
            if "\n" in text[s:e]:
                regions.append((s, e))
        for rs, re_ in regions:
            chunk = text[rs:re_]
            if len(chunk) > 2_000_000:
                continue
            for rx, label in ((P_USERPW, "prose:user/pw"), (P_SLASH, "prose:user/pw"), (P_STILL, "prose:secret_word_is")):
                for m in rx.finditer(chunk):
                    if rx is P_SLASH and not LOGIN_LINE.search(self.line_text(rs + m.start())):
                        continue
                    # user/pw keeps a trailing dot ('Expect1990.' is the whole password); other patterns strip it
                    pw = m.group("pw").rstrip(".,;:!?`'\")") if rx is P_STILL else m.group("pw").rstrip(",;:`'\")")
                    if not pw or R.is_placeholder(pw) or "://" in pw or "\n" in pw:
                        continue
                    ok = R.looks_random(pw) or R.looks_password(pw) or (re.fullmatch(r"[a-z0-9]{6,16}", pw) and re.search(r"\d", pw))
                    if not ok and rx is P_STILL and pw.lower() not in NOT_A_PASSWORD and re.fullmatch(r"[A-Za-z0-9]{6,64}", pw):
                        # a lone token right after 'password/login/code ... was/still/is': let Mellum2 judge it
                        ok = len(pw) >= 12 or re.search(r"[a-z][A-Z]", pw) or re.search(r"\b(?:was|still|->|=>)\s*[`'\"]?$",
                                                                                         m.group(0)[:m.start("pw") - m.start()])
                    is_host = HOST_VALUE.fullmatch(pw) and pw.rstrip(".").rsplit(".", 1)[-1].lower() in R.TLDS
                    shape = R.drop_shape(pw)
                    if shape == "dotted_identifier" and R.looks_password(pw):
                        shape = None                      # 'fuchs.slotted.wolke' is a passphrase, not os.path.join
                    if not ok or shape or "//" in pw or R.ENV_NAME_RE.match(pw) or EMAIL_VALUE.fullmatch(pw) or is_host:
                        continue
                    s = rs + m.start("pw")
                    self.add(s, s + len(pw), "ASK", [label], "", "prose")

    # 5. constant folding -----------------------------------------------------
    CONST_RE = re.compile(r"(?m)^[ \t]*(?:(?:const|let|var|val|final|static|private|public|protected|readonly|"
                          r"String|string|str|char\s*\*)\s+)*(?P<name>[A-Za-z_]\w*)\s*(?::\s*[\w<>\[\]]+\s*)?"
                          r"(?:=|:=)\s*(?P<lit>\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*')\s*;?\s*(?:#.*|//.*)?$")
    OPERAND = r"(?:\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|[A-Za-z_]\w*)"
    CONCAT_RE = re.compile(rf"{OPERAND}(?:\s*(?:\+|\.(?=\s*[\"'$])|\.\.)\s*{OPERAND})+")

    def fold(self):
        if self.fam not in ("clike", "hashy"):
            return
        text = self.text
        consts = {}
        for m in self.CONST_RE.finditer(text):
            lit = m.group("lit")
            consts[m.group("name")] = (lit[1:-1], m.start("lit") + 1, m.end("lit") - 1)
        for m in self.CONCAT_RE.finditer(text):
            parts = re.findall(self.OPERAND, m.group(0))
            if len(parts) < 2:
                continue
            values, spans = [], []
            ok = True
            pos = m.start()
            for p in parts:
                off = text.find(p, pos)
                pos = off + len(p)
                if p[0] in "\"'":
                    values.append(p[1:-1])
                    spans.append((off + 1, off + len(p) - 1))
                elif p in consts:
                    values.append(consts[p][0])
                    spans.append((consts[p][1], consts[p][2]))
                else:
                    ok = False
                    break
            if not ok or not any(text[m.start():m.end()].count(c) for c in "\"'") and len(spans) < 2:
                continue
            joined = "".join(values)
            ls, le = self.line_of(m.start())
            ls = max(ls, m.start() - 200)
            t = TARGET.match(text[ls:m.start()])
            key = strip_quotes(t.group("key")) if t else ""
            if not key:
                kv = KV_LEFT.search(text[ls:m.start()])
                key = strip_quotes(kv.group("key")) if kv else ""
            res = classify_value(joined, key, "kv", self.line_text(m.start()))
            if JWT_RE.fullmatch(joined) or R.known_prefix(joined) and not R.known_prefix(values[0]):
                res = ("MASK", ["folded_token"])
            if not res and "://" in joined:
                continue
            if res and res[0] in ("MASK", "ASK"):
                for s, e in spans:
                    if e > s:
                        self.add(s, e, res[0], res[1] + ["folded", f"joined:{joined[:80]}"], key, "folded")

    # ------------------------------------------------------------------------
    def run(self) -> list[Cand]:
        if "\x00" in self.text[:8000]:
            return []
        for step in (self.literals, self.config_lines, self.embedded, self.inline_kv, self.urls, self.tokens, self.pem,
                     self.charcodes, self.pii, self.ips, self.hosts, self.prose, self.fold):
            step()
        return self.cands


def scan_file(rel: str, text: str) -> list[Cand]:
    return FileScan(rel, text).run()
