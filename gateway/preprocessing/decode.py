"""Decoders: turn an encoded value into readable text so the same rules can judge what is inside.

Each function returns the decoded text, or None when the value is not that encoding or decodes to binary.
"""
from __future__ import annotations

import base64
import binascii
import json
import re

from .rules import B64_RE, B64URL_RE, HEX_RE

PRINTABLE_RE = re.compile(r"^[^\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+$")


def _text(b: bytes) -> str | None:
    try:
        s = b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not s or not PRINTABLE_RE.match(s):
        return None
    return s


def b64(v: str) -> str | None:
    s = v.strip()
    if len(s) < 8 or len(s) > 20000:
        return None
    if B64_RE.match(s):
        alt = None
    elif B64URL_RE.match(s):
        alt = b"-_"
    else:
        return None
    if HEX_RE.match(s) or s.isalpha() and (s.islower() or s.isupper()):
        return None          # hex strings and plain words are valid base64 by accident
    padded = s + "=" * (-len(s) % 4)
    try:
        raw = base64.b64decode(padded, altchars=alt, validate=True)
    except (binascii.Error, ValueError):
        return None
    return _text(raw)


def b64_is_binary(v: str) -> bool:
    """Valid base64 (with the length of real key material) that decodes to non-text bytes."""
    s = v.strip()
    if len(s) < 16 or not (B64_RE.match(s) or B64URL_RE.match(s)) or HEX_RE.match(s):
        return False
    if re.fullmatch(r"[A-Za-z_\-]+", s):
        return False        # identifiers like '__getNativeAnimationConfig' are valid base64 by accident
    try:
        raw = base64.b64decode(s + "=" * (-len(s) % 4), altchars=None if B64_RE.match(s) else b"-_", validate=True)
    except (binascii.Error, ValueError):
        return False
    return _text(raw) is None


def hexdec(v: str) -> str | None:
    s = v.strip()
    if len(s) < 16 or len(s) % 2 or not HEX_RE.match(s):
        return None
    try:
        return _text(bytes.fromhex(s))
    except ValueError:
        return None


CHARCODES_RE = re.compile(
    r"(?:String\.fromCharCode|bytes|bytearray|new\s+byte\s*\[\s*\]|byteArrayOf|chr_list|\[)\s*[\(\[{]{0,2}\s*"
    r"(?P<nums>\d{2,3}(?:\s*,\s*\d{2,3}){5,})\s*[\)\]}]")


def charcodes(nums: str) -> str | None:
    try:
        vals = [int(x) for x in re.split(r"\s*,\s*", nums.strip())]
    except ValueError:
        return None
    if not all(32 <= x < 127 for x in vals):
        return None
    return "".join(map(chr, vals))


def jwt(v: str) -> tuple[dict, dict | None] | None:
    """-> (header, payload or None) when v looks like a JWT."""
    parts = v.split(".")
    if len(parts) != 3 or not parts[0].startswith("eyJ"):
        return None
    def part(p):
        try:
            return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
        except Exception:  # noqa: BLE001
            return None
    head = part(parts[0])
    if not isinstance(head, dict) or "alg" not in head:
        return None
    payload = part(parts[1])
    return head, payload if isinstance(payload, dict) else None


def jwt_is_sample(payload: dict | None) -> bool:
    """The jwt.io documentation sample token."""
    return bool(payload) and str(payload.get("sub")) == "1234567890" and payload.get("name") == "John Doe"


def decode_any(v: str) -> tuple[str, str] | None:
    """Try the value encodings in order -> (encoding, decoded text)."""
    s = v.strip()
    if s.startswith("{") and s.endswith("}"):
        s = s[1:-1]
    d = hexdec(s)
    if d is not None:
        return "hex", d
    d = b64(s)
    if d is not None:
        return "b64", d
    return None
