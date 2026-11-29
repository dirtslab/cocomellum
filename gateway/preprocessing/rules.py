"""Hand-written word lists, value shapes and small classifiers used by the preprocessor.

Everything here is our own code: regexes, entropy, allow/deny lists. No trained model, no third-party
scanner rules. Example values come from public vendor documentation, never from bench/dev labels.
"""
from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter

# --------------------------------------------------------------------------- basic measures

def entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(k / n * math.log2(k / n) for k in c.values())


def char_classes(s: str) -> int:
    return sum((any(c.islower() for c in s), any(c.isupper() for c in s), any(c.isdigit() for c in s),
                any(not c.isalnum() for c in s)))


# --------------------------------------------------------------------------- key names

def key_words(key: str) -> list[str]:
    """'signingKeyHex' -> ['signing', 'key', 'hex'];  'DB_PW_A' -> ['db', 'pw', 'a']."""
    key = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key or "")
    key = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", key)
    return [w for w in re.split(r"[^A-Za-z0-9]+", key.lower()) if w]


# words that on their own make a key credential-like
STRONG = {"password", "passwd", "passwort", "pwd", "pw", "pass", "passphrase", "passcode", "secret", "secrets",
          "token", "tokens", "apikey", "credential", "credentials", "creds", "privatekey", "secretkey", "accesskey",
          "authtoken", "bearer", "sesame", "magic", "unlock", "kennwort", "mot", "contrasena"}
# words that need a value that looks random before they count
WEAK = {"key", "keys", "auth", "ident", "identity", "proof", "phrase", "login", "cookie", "session", "salt", "otp",
        "pin", "signing", "signature", "material", "blob", "private", "access", "word", "seed", "hmac", "cipher",
        "encryption", "master", "license", "server", "side", "shared", "sign", "nonce", "api", "client", "code",
        "vendor", "license", "nonce", "door", "entry", "gate", "lock"}
# pairs that are strong together
STRONG_PAIRS = [("api", "key"), ("private", "key"), ("secret", "key"), ("access", "key"), ("signing", "key"),
                ("encryption", "key"), ("master", "key"), ("client", "secret"), ("server", "side"),
                ("login", "phrase"), ("unlock", "code"), ("magic", "word"), ("shared", "secret"),
                ("signing", "material"), ("auth", "code"), ("access", "code"), ("recovery", "code"),
                ("partner", "key"), ("license", "key"), ("hmac", "key"), ("app", "secret"), ("consumer", "secret"),
                ("door", "code"), ("entry", "phrase"), ("entry", "code"), ("gate", "code"), ("lock", "code"),
                ("access", "phrase"), ("secret", "phrase"), ("pass", "code"), ("pin", "code"), ("safe", "word")]
# last word that turns a credential-ish key into metadata about the credential
CANCEL_LAST = {"env", "source", "src", "path", "file", "filename", "files", "header", "headers", "alg", "algorithm",
               "algo", "endpoint", "url", "uri", "urls", "name", "names", "id", "ids", "at", "fingerprint", "digest",
               "type", "length", "len", "size", "format", "prefix", "suffix", "field", "fields", "param", "var",
               "variable", "location", "dir", "ref", "label", "policy", "mode", "method", "scheme", "expiry",
               "expires", "expiration", "ttl", "timeout", "version", "count", "rotated", "hint", "help", "regex",
               "pattern", "template", "provider", "store", "cursor", "enabled", "required", "min", "max",
               "description", "desc", "title", "text", "message", "msg", "prompt", "error", "errors", "class",
               "handler", "callback", "event", "events", "service", "options", "option", "config", "settings",
               "manager", "validator", "factory", "builder", "flag", "set", "get", "list", "map", "dict", "len",
               "column", "col", "table", "index", "idx", "key_name", "kind", "status", "state", "lifetime",
               "duration", "interval", "reset", "changed", "updated", "created", "valid", "validity", "strength",
               "policy", "rules", "rule", "confirm", "confirmation", "placeholder", "hash", "hashed", "salted",
               "cert", "certificate",
               "encrypted", "enc", "algorithm", "storage", "cache", "secure", "httponly", "samesite", "domain",
               "host", "port", "user", "username", "page", "uri", "query", "input", "button", "form", "view", "tab",
               "selector", "element", "char", "chars", "bytes", "bits", "rounds", "iterations", "cost", "level"}
# words anywhere in the key that mean "public / not real"
CANCEL_ANY = {"publishable", "public", "pub", "pubkey", "example", "sample", "dummy", "fake", "mock", "vector",
              "fixture", "known", "test_vector", "site", "commit", "sha", "sha1", "sha256", "md5", "checksum",
              "integrity", "revision", "build", "release", "etag", "x5c", "x5t", "kid", "thumbprint",
              "csrf", "xsrf", "correlation", "request", "trace", "span", "uuid", "guid", "hash",
              "hashes", "digest", "peer", "ciphertext", "plaintext", "aad", "iv", "tag", "output", "input", "expected",
              "derive", "result", "msg", "message", "hashed", "page", "pagination"}
# keys whose value is never a secret by itself (host keys go to the host classifier instead)
NEVER_KEYS = {"user", "username", "user_name", "login_name", "dbname", "database", "db_name", "charset", "encoding",
              "port", "table", "schema", "lang", "locale", "version", "scope", "description", "title", "name",
              "email", "mail", "id", "type", "kind", "method", "format", "mode", "path", "file", "dir", "url",
              "content_type", "contenttype", "class", "style", "href", "src", "alt", "role", "label", "value_type"}
HOST_KEYS = {"host", "hostname", "server", "endpoint", "address", "addr", "domain", "fqdn", "upstream", "backend",
             "db_host", "redis_host", "server_name", "servername", "target", "remote"}


def key_strength(key: str) -> tuple[str, list[str]]:
    """-> ('meta' | 'strong' | 'weak' | 'host' | 'never' | 'none', words)."""
    words = key_words(key)
    if not words:
        return "none", words
    joined = "_".join(words)
    wset = set(words)
    if wset & CANCEL_ANY:
        return "meta", words
    if words[-1] in CANCEL_LAST and len(words) > 1:
        # 'session_id' is metadata, but 'cookie_secret_hash' too; 'secret' alone is not cancelled
        return "meta", words
    if joined in NEVER_KEYS or (len(words) == 1 and words[0] in NEVER_KEYS):
        return "never", words
    if joined in HOST_KEYS or words[-1] in {"host", "hostname", "fqdn", "endpoint", "upstream"}:
        return "host", words
    if wset & STRONG:
        return "strong", words
    for a, b in STRONG_PAIRS:
        if a in wset and b in wset:
            return "strong", words
    if wset & WEAK:
        return "weak", words
    return "none", words


# --------------------------------------------------------------------------- value shapes

PLACEHOLDER_RE = re.compile(
    r"^(?:<[^>]*>|\$\{[^}]*\}|\$\([^)]*\)|\{\{.*\}\}|%\(.*\)s?|%[sd]|\$[A-Za-z_][A-Za-z0-9_]*|\$\d|"
    r"[xX*#.\-_?]{3,}|null|none|nil|undefined|true|false|yes|no|on|off|empty|"
    r"change[_\-]?me|changeit|replace[_\-]?me|todo|tbd|fixme|redacted|hidden|masked|secret|secrets|password|"
    r"passwd|pass|token|apikey|api[_\-]?key|key|value|string|text|default|admin|root|guest|user|username|"
    r"(?:your|my|some|the|a)[_\-].*|example.*|sample.*|dummy.*|test.*|fake.*|mock.*|placeholder.*|insert.*|"
    r"enter.*|put.*here|.*_here|xxx.*|foo|bar|baz|qux|foobar|hello|world|whatever|something|anything|"
    r"abc|abcd|abc123|abcdef|123|1234|12345|123456|1234567|12345678|123456789|qwerty|letmein|s3cr3t|p@ssw0rd)$",
    re.I)
ALGORITHMS = {"rs256", "rs384", "rs512", "hs256", "hs384", "hs512", "es256", "es384", "es512", "ps256", "eddsa",
              "scrypt", "bcrypt", "argon2", "argon2id", "argon2i", "pbkdf2", "sha1", "sha256", "sha512", "md5",
              "hmac-sha1", "hmac-sha256", "hmac-sha512", "aes", "aes-128-gcm", "aes-256-gcm", "aes-256-cbc", "rsa",
              "ed25519", "ecdsa", "plain", "basic", "bearer", "digest", "oauth", "oauth2", "jwt", "none", "hmac"}
# public vendor-documentation examples (AWS docs, jwt.io, IBAN registry examples)
KNOWN_EXAMPLES = {"AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                  "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", "DE89370400440532013000",
                  "GB82WEST12345698765432", "GB29NWBK60161331926819", "FR1420041010050500013M02606",
                  "NL91ABNA0417164300", "CH9300762011623852957", "AT611904300234573201"}

ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")
PATH_RE = re.compile(r"^(?:~|\.{1,2})?/[\w.@\-/]*$|^[A-Za-z]:\\|^(?:[a-z0-9_.\-]+/){2,}[a-z0-9_.\-]*$")
HEADER_RE = re.compile(r"^(?:X-)?[A-Z][A-Za-z]*(?:-[A-Z][A-Za-z]*)+$|^(?:Authorization|Cookie|Bearer|Basic)$")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
ULID_RE = re.compile(r"^[0-9A-Z]{26}$")
SEMVER_RE = re.compile(r"^v?\d+(?:\.\d+){1,3}(?:[-+][\w.\-]+)?$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$")
HASH_LABEL_RE = re.compile(r"^(?:sha\d{1,3}|md5|sha512|sha384|blake2b?|xxh\d+)[:\-=]", re.I)
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
B64URL_RE = re.compile(r"^[A-Za-z0-9_\-]+={0,2}$")
IDENT_DOTTED_RE = re.compile(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+$")
SNAKE_WORDS_RE = re.compile(r"^[a-z]+(?:[_\-][a-z]+)+$")
CAMEL_IDENT_RE = re.compile(r"^[A-Za-z][a-z]+(?:[A-Z][a-z]+)+$")
MIME_RE = re.compile(r"^[a-z]+/[a-z0-9.+\-]+(?:;.*)?$")
CURSOR_RE = re.compile(r"^[a-z_]+:\d+(?::[a-z_]+:\d+)*$")
PUBLIC_BY_DESIGN = [
    re.compile(r"^pk_(?:live|test)_"),                     # Stripe publishable key
    re.compile(r"^6L[0-9A-Za-z_\-]{38}$"),                 # reCAPTCHA site key
    re.compile(r"\.apps\.googleusercontent\.com$"),        # OAuth client id
    re.compile(r"^(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-\S+) AAAA"),
    re.compile(r"^SHA256:[A-Za-z0-9+/]{20,}=?$"),          # ssh key fingerprint
    re.compile(r"^GA\d\.\d\."),                            # Google Analytics cookie
    re.compile(r"^\{?AQAAAB"),                             # Jenkins-encrypted blob (not usable without master key)
    re.compile(r"^data:[a-z]+/[\w.+\-]+;base64,"),         # data URI (images, fonts)
]
CODE_EXPR_RE = re.compile(r"[(){}\[\]]|\s(?:\+|&&|\|\||\?|==)\s|^\w+\(|->|::")


def is_placeholder(v: str) -> bool:
    s = v.strip()
    if not s or PLACEHOLDER_RE.match(s):
        return True
    if "\\n" in s or "\\t" in s or "\t" in s:
        return True
    if len(s) >= 6 and len(set(s.lower())) <= 3:     # 0b0b0b0b..., aaaaaa
        return True
    if alphabet_run(s) or re.fullmatch(r"(?:\\x[0-9a-fA-F]{2})+", s):
        return True
    if re.search(r"(?i)example|dummy|placeholder|changeme|your[_\-]|_here\b|redacted|xxxx|removed|omitted|"
                 r"stripped|censored|scrubbed|hidden|masked|not[_\- ]?set|undefined", s):
        return True
    return False


def drop_shape(v: str, kstrength: str = "none") -> str | None:
    """Return a reason when the value has a shape that is (almost) never a secret."""
    s = v.strip()
    if s in KNOWN_EXAMPLES or "EXAMPLE" in s:
        return "known_example"
    for rx in PUBLIC_BY_DESIGN:
        if rx.search(s):
            return "public_by_design"
    if HASH_LABEL_RE.match(s):
        return "labelled_hash"
    if re.search(r"(?:^|[-_.])(?:PUB|PUBLIC|pub|public|Public)(?:$|[-_.])", s):
        return "public_key_reference"
    if ENV_NAME_RE.match(s):
        return "env_var_name"
    if s.lower() in ALGORITHMS:
        return "algorithm"
    if HEADER_RE.match(s):
        return "header_name"
    if DATE_RE.match(s):
        return "timestamp"
    if SEMVER_RE.match(s):
        return "version"
    if MIME_RE.match(s) and "/" in s and len(s) < 80 and not any(c.isdigit() for c in s.split("/")[0]):
        return "mime"
    if PATH_RE.match(s) and not B64_RE.match(s.replace("/", "")) or (s.startswith(("/", "~/", "./", "../")) and " " not in s):
        return "path"
    if UUID_RE.match(s) and kstrength != "strong":
        return "uuid"
    if ULID_RE.match(s) and kstrength not in ("strong", "weak"):
        return "request_id"
    if IDENT_DOTTED_RE.match(s) and not re.search(r"\d", s) and kstrength != "strong":
        return "dotted_identifier"
    if CODE_EXPR_RE.search(s) and (kstrength != "strong" or re.search(r"\w\(.*\)", s)):
        return "code_expression"
    return None


def echoes_key(v: str) -> bool:
    """'CustomToken', 'TestAuthToken', 'access_token_secret', 'my_id_token': identifiers, not values."""
    if not re.fullmatch(r"[A-Za-z0-9_\-.]+", v) or not re.search(r"[_\-.]|[a-z][A-Z]", v):
        if not re.fullmatch(r"[A-Za-z_\-]+", v):
            return False
    return bool(re.search(r"(?i)token|secret|passw|passphrase|phrase|apikey|api_key|auth|key$|credential|session|"
                          r"identity|sha\d|md5|hash", v))


def identifier_shaped(v: str) -> bool:
    """'KAS-ECC-CDH_P-224_C16', 'CAMELLIA-128-CFB', 'BOB_cf_sect409k1_PUB': names made of short pieces."""
    toks = [t for t in re.split(r"[-_:.]", v) if t]
    return len(toks) >= 3 and all(len(t) <= 12 for t in toks)


def name_like(v: str) -> bool:
    """'ALICE_secp112r2', 'ED448-1', 'ffdhe4096-1': names made of plain word chunks (no mixed-case noise)."""
    chunks = [c for c in re.split(r"[-_.]", v) if c]
    return len(chunks) >= 2 and len(v) <= 40 and all(re.fullmatch(r"[a-z0-9]+|[A-Z0-9]+|[A-Z][a-z0-9]+", c) for c in chunks)


def alphabet_run(v: str) -> bool:
    """'abcdefghijklmnopqrstuvwxyz0123456789', '0123456789abcdef': keyboard / alphabet sequences."""
    s = v.lower()
    runs = sum(1 for i in range(len(s) - 1) if ord(s[i + 1]) - ord(s[i]) == 1)
    return len(s) >= 8 and runs >= 0.6 * (len(s) - 1)


def hex_is_pattern(v: str) -> bool:
    """Sequential / repeating / digits-only hex: test vectors, not key material."""
    s = v.lower()
    if not HEX_RE.match(s):
        return False
    if s.isdigit():
        return True
    b = [int(s[i:i + 2], 16) for i in range(0, len(s) - 1, 2)]
    if len(b) >= 4:
        diffs = [(b[i + 1] - b[i]) % 256 for i in range(len(b) - 1)]
        if max(Counter(diffs).values()) >= 0.6 * len(diffs):
            return True
    return len(set(s)) <= 6


VOWELS = set("aeiou")


def gibberish(v: str) -> bool:
    """Random letters, not a word: 'cgbtelejy', 'rhmnsnjvnu', 'cvyq_ztseck', 'ersbgpp'.
    Real words and names ('brown', 'react', 'secp112r2', 'ALICE') are not. Letter-pattern test only:
    a run of >= 4 consonants (y counts as consonant), or a long chunk with almost no vowels."""
    chunks = [c for c in re.split(r"[^a-z]+", v.lower()) if len(c) >= 4]
    if not chunks or len("".join(chunks)) < 5:
        return False
    common = re.compile(r"(?:tch|ngth|ngst|ght|nts|rst|str|sch|chr|phr|thr|spr|scr|ndr|mpt|nct)")
    for c in chunks:
        c = common.sub("a", c)             # English letter clusters ('strength', 'nightly') count as a vowel
        if re.search(r"[^aeiou]{4,}", c):
            return True
        if len(c) >= 6 and sum(ch in VOWELS for ch in c) / len(c) < 0.2:
            return True
    return False


def dotted_identifier(s: str) -> bool:
    """'os.path.join', 'Foo.Bar': dotted identifiers. 'm0.zn65273gf56...' (digit runs) is not."""
    return bool(IDENT_DOTTED_RE.match(s)) and not re.search(r"\d{3,}", s)


def word_identifier(s: str) -> bool:
    """'__getNativeAnimationConfig', 'UNSAFE_componentWillReceiveProps', 'releaseHeldEventType': letters and
    underscores only, made of word segments. Random letters ('Aukzmnnpmjhins') are excluded via gibberish()."""
    if not re.fullmatch(r"_*[A-Za-z]+(?:_+[A-Za-z]+)*_*", s) or gibberish(s):
        return False
    letters = sum(c.isalpha() for c in s)
    words = re.findall(r"[A-Z][a-z]{2,}|[a-z]{3,}|[A-Z]{2,}(?![a-z])", s)
    return len(words) >= 2 and sum(map(len, words)) >= 0.8 * letters


def looks_random(v: str) -> bool:
    """Token-like: long, no spaces, several character classes, high entropy."""
    s = v.strip()
    if len(s) < 16 or len(s) > 4096 or re.search(r"\s", s):
        return False
    if not re.fullmatch(r"[A-Za-z0-9+/=_\-.~:{}@!$%*#^&]+", s):
        return False
    if HEX_RE.match(s):
        return len(s) >= 24 and entropy(s) >= 3.0 and not hex_is_pattern(s)
    if identifier_shaped(s) or word_identifier(s):
        return False
    e = entropy(s)
    if char_classes(s) < 2 or not re.search(r"\d", s) and char_classes(s) < 3:
        return False
    if SNAKE_WORDS_RE.match(s) or CAMEL_IDENT_RE.match(s) or dotted_identifier(s):
        return False
    return e >= (3.3 if len(s) < 24 else 3.6)


def looks_password(v: str) -> bool:
    """Password-like: 6-64 chars, no spaces, mixes letters with digits or symbols, not an identifier."""
    s = v.strip()
    if not 6 <= len(s) <= 64 or re.search(r"\s", s):
        return False
    if s.isdigit() or SEMVER_RE.match(s) or DATE_RE.match(s) or "://" in s:
        return False
    has_alpha = any(c.isalpha() for c in s)
    has_digit = any(c.isdigit() for c in s)
    has_sym = any(not c.isalnum() for c in s)
    if not has_alpha:
        return False
    if re.fullmatch(r"[a-z]+(?:[._\-][a-z]+){2,}\d*", s):      # word.word.word passphrase
        return True
    if not (has_digit or has_sym):
        return False
    if re.fullmatch(r"[A-Za-z_]+\d{1,2}", s) and s.lower() == s and s.count("_") == 1:   # var_name1
        return False
    if dotted_identifier(s) or re.fullmatch(r"[\w\-]+\.(?:py|js|ts|go|rb|java|json|ya?ml|md|txt|cfg|conf|sh|html?|css|png|jpg|svg|xml|lock|toml)", s, re.I):
        return False
    return True


# --------------------------------------------------------------------------- known token formats

KNOWN_PREFIXES = [
    ("stripe", r"\b[rs]k_(?:live|test)_[0-9A-Za-z]{10,}"),
    ("stripe_webhook", r"\bwhsec_[0-9A-Za-z]{20,}"),
    ("github", r"\bgh[pousr]_[0-9A-Za-z]{30,}"),
    ("github_pat", r"\bgithub_pat_[0-9A-Za-z_]{30,}"),
    ("gitlab", r"\bglpat-[0-9A-Za-z_\-]{20,}"),
    ("slack", r"\bxox[abposre]-[0-9A-Za-z\-]{10,}"),
    ("slack_app", r"\bxapp-\d-[0-9A-Za-z\-]{10,}"),
    ("slack_webhook", r"(?<=hooks\.slack\.com/services/)T[0-9A-Z]{6,}/B[0-9A-Z]{6,}/[0-9A-Za-z]{16,}"),
    ("aws_key_id", r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b"),
    ("google_api", r"\bAIza[0-9A-Za-z_\-]{35}"),
    ("google_oauth", r"\bya29\.[0-9A-Za-z_\-]{20,}"),
    ("npm", r"\bnpm_[0-9A-Za-z]{36}\b"),
    ("sendgrid", r"\bSG\.[0-9A-Za-z_\-]{16,}\.[0-9A-Za-z_\-]{16,}"),
    ("openai", r"\bsk-(?:proj-|ant-)?[0-9A-Za-z_\-]{32,}"),
    ("huggingface", r"\bhf_[0-9A-Za-z]{30,}"),
    ("shopify", r"\bshp(?:at|ss|ca|pa)_[0-9a-fA-F]{32}"),
    ("digitalocean", r"\bdo[po]_v1_[0-9a-f]{64}"),
    ("pypi", r"\bpypi-AgE[0-9A-Za-z_\-]{50,}"),
    ("grafana", r"\bglsa_[0-9A-Za-z_]{32,}"),
    ("docker", r"\bdckr_pat_[0-9A-Za-z_\-]{20,}"),
    ("twilio_key", r"\bSK[0-9a-f]{32}\b"),
    ("facebook", r"\bEAA[CG][0-9A-Za-z]{30,}"),
    ("square", r"\bsq0(?:atp|csp)-[0-9A-Za-z_\-]{22,}"),
    ("azure_sas", r"\bsig=[0-9A-Za-z%+/]{30,}={0,2}"),
    ("mailgun", r"\bkey-[0-9a-f]{32}\b"),
    ("age", r"\bAGE-SECRET-KEY-1[0-9A-Z]{50,}"),
]
KNOWN_PREFIX_RE = re.compile("|".join(f"(?P<{n}>{p})" for n, p in KNOWN_PREFIXES))


def known_prefix(v: str) -> str | None:
    m = KNOWN_PREFIX_RE.search(v)
    if m and m.group(0) not in KNOWN_EXAMPLES and "EXAMPLE" not in m.group(0):
        return m.lastgroup
    return None


# --------------------------------------------------------------------------- hosts

TLDS = {"com", "net", "org", "io", "de", "cloud", "dev", "app", "ai", "co", "uk", "eu", "ch", "at", "nl", "fr", "it",
        "es", "pl", "ru", "cn", "jp", "us", "ca", "au", "be", "se", "no", "dk", "fi", "cz", "hu", "ro", "bg", "gr",
        "pt", "ie", "lu", "zone", "ng", "internal", "local", "corp", "lan", "intra", "intranet", "site", "tech",
        "online", "xyz", "info", "biz", "me", "tv", "cc", "in", "br", "mx", "kr", "tw", "hk", "sg", "nz", "za",
        "edu", "gov", "mil", "int", "systems", "network", "services", "company", "group", "global", "host",
        "server", "cluster", "svc", "test", "example", "invalid", "localhost", "home", "office", "priv", "private"}
PUBLIC_DOMAINS = {
    "github.com", "githubusercontent.com", "github.io", "gitlab.com", "bitbucket.org", "stripe.com", "pypi.org",
    "python.org", "slack.com", "googleapis.com", "google.com", "gstatic.com", "googleusercontent.com", "gmail.com",
    "microsoftonline.com", "microsoft.com", "windows.net", "azure.com", "live.com", "office.com", "auth0.com",
    "okta.com", "npmjs.org", "npmjs.com", "yarnpkg.com", "docker.io", "docker.com", "quay.io", "gcr.io",
    "amazon.com", "cloudflare.com", "apple.com", "mozilla.org", "w3.org", "schema.org", "example.com",
    "example.org", "example.net", "wikipedia.org", "readthedocs.io", "readthedocs.org", "apache.org",
    "golang.org", "go.dev", "rubygems.org", "nodejs.org", "maven.org", "gradle.org", "jetbrains.com",
    "stackoverflow.com", "twitter.com", "x.com", "facebook.com", "linkedin.com", "youtube.com", "sentry.io",
    "heroku.com", "herokuapp.com", "digitalocean.com", "datadoghq.com", "pagerduty.com", "atlassian.net",
    "atlassian.com", "jira.com", "travis-ci.org", "circleci.com", "codecov.io", "shields.io", "jsdelivr.net",
    "unpkg.com", "cdnjs.cloudflare.com", "fonts.googleapis.com", "openai.com", "anthropic.com",
    "letsencrypt.org", "kubernetes.io", "k8s.io", "helm.sh", "terraform.io", "hashicorp.com", "mongodb.com",
    "redis.io", "postgresql.org", "mysql.com", "elastic.co", "grafana.com", "prometheus.io", "jenkins.io",
    "oracle.com", "ibm.com", "debian.org", "ubuntu.com", "alpinelinux.org", "fedoraproject.org", "centos.org",
    "kernel.org", "gnu.org", "opensource.org", "creativecommons.org", "json.org", "yaml.org", "ietf.org",
    "rfc-editor.org", "iana.org", "twilio.com", "sendgrid.net", "mailgun.org", "paypal.com", "shopify.com",
    "spring.io", "baidu.com", "qq.com", "aliyun.com", "alipay.com", "localhost", "jwt.io", "openid.net",
    "oauth.net", "vercel.app", "netlify.app", "gitee.com", "medium.com", "reddit.com", "npm.im", "golang.com",
    "pkg.go.dev", "crates.io", "rust-lang.org", "php.net", "ruby-lang.org", "swift.org", "kotlinlang.org",
    "android.com", "chromium.org", "firebaseio.com", "firebase.google.com", "appspot.com", "cloudfront.net",
    "akamaihd.net", "fastly.net", "bootstrapcdn.com", "jquery.com", "getbootstrap.com", "fontawesome.com"}
AWS_PRIVATE_SERVICES = re.compile(r"\.(?:rds|cache|redshift|es|elasticache|docdb|neptune|memorydb|kafka|mq)\.amazonaws\.com$|"
                                  r"\.(?:rds|cache)\.[a-z0-9\-]+\.amazonaws\.com$|"
                                  r"^internal-.*\.elb\.amazonaws\.com$|\.ng\.\d{4}\.[a-z0-9]+\.cache\.amazonaws\.com$")
INTERNAL_HOST_RE = re.compile(r"(?:^|\.)(?:internal|intranet|intra|corp|lan|priv|private|int)\.|"
                              r"-(?:internal|intranet|intra)\.|"
                              r"\.(?:internal|corp|lan|intra|svc\.cluster\.local)$")
ROLE_WORDS = {"prod", "production", "prd", "stage", "staging", "stg", "uat", "qa", "preprod", "primary", "replica",
              "master", "slave", "secondary", "db", "database", "pg", "postgres", "mysql", "mongo", "mq", "queue",
              "rabbit", "kafka", "redis", "cache", "memcache", "vault", "grafana", "kibana", "jenkins", "bastion",
              "jump", "jumphost", "admin", "ldap", "smtp", "imap", "crm", "erp", "billing", "ledger", "payments",
              "payment", "etl", "reports", "reporting", "metrics", "monitoring", "prometheus", "elastic", "es",
              "backup", "build", "ci", "registry", "nexus", "artifactory", "sonar", "gitlab", "git", "vpn", "proxy",
              "gateway", "auth", "sso", "identity", "keycloak", "api", "internal", "worker", "batch", "warehouse",
              "dwh", "analytics", "storage", "files", "nas", "sftp", "ftp", "mail", "ops", "infra", "k8s", "kube",
              "node", "srv", "app", "web", "svc", "dev", "test"}


def host_registered(h: str) -> str:
    parts = h.lower().rstrip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else h


def is_public_host(h: str) -> bool:
    h = h.lower().rstrip(".")
    if h in PUBLIC_DOMAINS or h == "localhost":
        return True
    for d in PUBLIC_DOMAINS:
        if h.endswith("." + d):
            return True
    if h.endswith(".amazonaws.com") and not AWS_PRIVATE_SERVICES.search(h):
        return True        # sts.amazonaws.com, ec2.eu-central-1.amazonaws.com, s3...
    return False


def classify_host(h: str, context: bool = False) -> tuple[str, str] | None:
    """-> (bucket, reason) or None when the host is not interesting.

    context=True when the line/file talks about servers (host:, ssh, backup, 'our', infra files ...)."""
    h = h.lower().rstrip(".")
    if is_public_host(h) or h.startswith(("www.", "docs.", "blog.", "cdn.", "static.", "help.", "support.")):
        return None
    # reserved for local development / local networks (mDNS, minikube, /etc/hosts), not company infrastructure
    if h.endswith((".local", ".localhost", ".test", ".example", ".invalid", ".home.arpa")):
        return None
    if AWS_PRIVATE_SERVICES.search(h):
        return "MASK", "host:aws_private_service"
    if INTERNAL_HOST_RE.search(h):
        return "ASK", "host:internal_label"
    labels = h.split(".")
    if len(labels) < 2 or labels[-1] not in TLDS:
        return None
    first = re.split(r"[\-\d]+", ".".join(labels[:-2]) if len(labels) > 2 else labels[0])
    if set(w for w in first if w) & ROLE_WORDS:
        return "ASK", "host:role_word"
    if context and len(labels) >= 2:
        return "ASK", "host:context"
    return None


# --------------------------------------------------------------------------- IPs

PUBLIC_RESOLVERS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "208.67.222.222", "208.67.220.220"}
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
IP_CONTEXT_RE = re.compile(r"(?i)\b(?:prod|production|bastion|jump|server|servers|host|db|database|vpn|gateway|"
                           r"our|us|we|internal|office|backend|ssh|node|cluster|block|range|subnet|allow|whitelist|"
                           r"allowlist|firewall|egress|ingress)\b")


def classify_ip(ip: str, line: str) -> tuple[str, str] | None:
    base = ip.split("/")[0]
    try:
        a = ipaddress.ip_address(base)
    except ValueError:
        return None
    if a.is_loopback or a.is_unspecified or a.is_multicast or a.is_link_local or base.endswith(".255"):
        return None
    if base in PUBLIC_RESOLVERS or any(a in n for n in DOC_NETS):
        return None
    if a.is_private:
        if base in ("192.168.0.1", "192.168.1.1", "10.0.0.1", "172.17.0.1", "10.0.2.2") or base.endswith(".0"):
            return None
        return "ASK", "ip:private"
    if IP_CONTEXT_RE.search(line):
        return "ASK", "ip:public_with_context"
    return None


# --------------------------------------------------------------------------- PII

ROLE_MAILBOXES = {"press", "privacy", "security", "info", "support", "noreply", "no-reply", "donotreply", "admin",
                  "contact", "hello", "help", "sales", "marketing", "team", "office", "hr", "jobs", "careers",
                  "legal", "abuse", "postmaster", "webmaster", "hostmaster", "billing", "accounts", "dev", "devs",
                  "ops", "root", "mail", "service", "feedback", "newsletter", "media", "community", "maintainers",
                  "notifications", "bot", "ci", "build", "git", "github", "dependabot", "renovate", "test", "user",
                  "example", "foo", "bar", "someone", "somebody", "john", "jane", "john.doe", "jane.doe", "nobody"}
PUBLIC_MAIL_DOMAINS = {"example.com", "example.org", "example.net", "test.com", "localhost", "users.noreply.github.com",
                       "noreply.github.com", "domain.com", "email.com", "mail.com", "yourdomain.com", "company.com"}
FICTIONAL_PHONES = [re.compile(r"^\+44\s?20\s?7946\s?0\d{3}$"), re.compile(r"^\+1[\s\-]?\(?\d{3}\)?[\s\-]?555[\s\-]?01\d\d$")]


def classify_email(addr: str) -> tuple[str, str] | None:
    local, _, dom = addr.lower().rpartition("@")
    if not local or dom in PUBLIC_MAIL_DOMAINS or dom.endswith((".example", ".test", ".invalid")):
        return None
    if local in ROLE_MAILBOXES or local.split("+")[0] in ROLE_MAILBOXES:
        return None
    if re.fullmatch(r"[a-z]+[._\-][a-z]+\d*|[a-z][._][a-z]+\d*|[a-z]+\d{1,4}", local):
        return "MASK", "pii:personal_email"
    return None


def iban_ok(s: str) -> bool:
    s = s.replace(" ", "").upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{10,30}", s):
        return False
    n = "".join(str(int(c, 36)) for c in s[4:] + s[:4])
    return int(n) % 97 == 1


def phone_fictional(p: str) -> bool:
    return any(rx.match(p.strip()) for rx in FICTIONAL_PHONES)


# hand-written list of common given names (German / English / international) used only next to other PII
FIRST_NAMES = set("""
anna anne annika antonia ben benjamin bernd birgit carla carl carsten christian christina clara daniel david dennis
dirk elena elias elisabeth ella emil emilia emily emma eva fabian felix finn florian frank franz frieda friedrich
georg greta hanna hannah hans heike heinz helena helga henrik ida isabel jakob jan jana jens johanna johannes jonas
jonathan josef julia julian jule justus karl karin katharina kathrin kevin klaus lara laura lea leah lena leni leo
leon leonie lina linus lisa lotta louis luca lucas luis luisa lukas maja marc marco maria marie mario markus martin
marvin mathilda matthias max maximilian mia michael michelle mila milan moritz nadine nico niklas nils noah nora ole
oliver oskar patrick paul paula peter petra philipp rafael ralf rebecca robert ronja rosa sabine sandra sara sarah
sebastian simon sofia sophia sophie stefan stephan susanne sven thomas tim tobias tom ute valentin vanessa victoria
viktor wolfgang yannik yusuf zoe adam alex alexander alice amelia andrew anthony arthur charlotte chloe chris daniel
edward ethan george grace harry henry isabella jack jacob james jessica john joseph joshua kate liam lily lucy mark
mason matthew megan noah olivia oscar rachel richard ryan samuel sam sophie thomas william ahmet ali fatma mehmet
mustafa elif can emre deniz aylin olga ivan dmitri natalia sergei pierre camille chiara giulia lorenzo sofia mateo
""".split())
NAME_RE = re.compile(r"\b([A-Z][a-zäöüé]+)\s+([A-Z][a-zäöüß]+(?:-[A-Z][a-zäöüß]+)?)\b")
ADDRESS_RE = re.compile(r"\b(?:[A-ZÄÖÜ][\wäöüß\-]*(?:straße|strasse|str\.|weg|platz|allee|gasse|ring|damm|ufer|chaussee)|"
                        r"[A-ZÄÖÜ][\wäöüß\-]+\s(?:Straße|Strasse|Str\.|Weg|Platz|Allee|Gasse|Ring|Damm|Ufer|Chaussee))"
                        r"\s+\d+[a-z]?,\s*\d{5}\s+[A-ZÄÖÜ][\wäöüß\-]+")
