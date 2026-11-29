"""HTTPS proxy of the live gateway: masks Copilot's model traffic in place (notes/live-gateway.md, "The proxy").

    Copilot CLI ──CONNECT──▶ live_mitm ──TLS──▶ api.*.githubcopilot.com      (Copilot's own model, unchanged)
    HTTPS_PROXY=http://mpg:<token>@127.0.0.1:<port>
    NODE_EXTRA_CA_CERTS=<our CA>

    *.githubcopilot.com   TLS terminated with a per-host leaf signed by the gateway CA. Every request body and
                          client WebSocket message is decompressed (zstd/gzip/deflate) and masked
                          (vault.mask_json); the request line (path, query string) and the headers are
                          forwarded as they are. Every JSON, SSE and WebSocket answer is restored
                          (live_stream), SSE live, event by event. Only the placeholders sent upstream on that
                          connection are restored: any other <SECRET_N> (guessed, another workspace's, the CA
                          key) stays literal.
    telemetry.*           answered locally, never forwarded (it carries file contents), unless telemetry="mask"
    anything else         blind tunnel (auth, user info), logged by host

Fail closed: a request body that can't be decoded or masked (unknown encoding, not UTF-8, broken JSON, any
exception) is answered with 502 and never forwarded. On a WebSocket the same cases close with 1008.

The JSONL log (0600) holds one line per request. With MPG_LIVE_LOG_BODIES (default on) the *masked* request
body and the raw upstream answer go to live-bodies/<id>.req[.json] and <id>.resp (the id of the log line; it
holds the pid, so gateways sharing the directory never overwrite each other's files). A WebSocket answer is
saved as one SSE-style "data:" block per upstream text message. Both only ever contain placeholders, so together
they are the evidence of exactly what left the machine.
"""

from __future__ import annotations

import base64
import contextlib
import ctypes
import errno
import fcntl
import hmac
import itertools
import json
import os
import re
import secrets
import select
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import zlib
from pathlib import Path
from urllib.parse import unquote, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from live_stream import SSEParser, StreamRestorer, restore_sse_close, restore_sse_event  # noqa: E402

MAX_HEAD = 64 * 1024
MAX_BODY = 64 * 1024 * 1024           # request bodies and whole (non-streamed) answers
MAX_DECOMPRESSED = 256 * 1024 * 1024  # zip-bomb guard
MAX_WS_MESSAGE = 64 * 1024 * 1024
MAX_LOGGED_RESP = 8 * 1024 * 1024
CONNECT_TIMEOUT = 30
IDLE_TIMEOUT = 600  # a model answer can pause for minutes (reasoning) without being dead

MODEL_PATHS = frozenset({"/responses", "/v1/responses", "/chat/completions", "/v1/chat/completions", "/v1/messages"})
NDJSON_TYPES = frozenset({"application/x-json-stream", "application/x-ndjson", "application/ndjson",
                          "application/jsonl"})
HOP_BY_HOP = frozenset({"connection", "keep-alive", "te", "trailer", "transfer-encoding", "upgrade"})
HOST_RX = re.compile(r"(?=.{1,253}\Z)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\Z")
LEAF_MAX_AGE = 300 * 86400  # leaves are valid 365 days; renew well before


class _BadRequest(Exception):
    pass


class _ClientGone(Exception):
    pass


# --- small helpers ----------------------------------------------------------------------------------------

def _private_dir(p: Path) -> Path:
    p.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(p, 0o700)
    return p


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


@contextlib.contextmanager
def _file_lock(path: Path):
    """Inter-process lock: two gateways starting at once must not both create the CA."""
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _dump_json(obj) -> bytes:
    try:
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except UnicodeEncodeError:  # lone surrogates from \ud800 escapes: escaped they are still valid JSON
        return json.dumps(obj, separators=(",", ":")).encode("ascii")


def _hget(headers, name: str, default: str | None = None) -> str | None:
    name = name.lower()
    for k, v in headers:
        if k.lower() == name:
            return v
    return default


def _htokens(headers, name: str) -> set[str]:
    name = name.lower()
    return {t.strip().lower() for k, v in headers if k.lower() == name for t in v.split(",") if t.strip()}


def _mime(headers) -> str:
    return (_hget(headers, "content-type") or "").split(";")[0].strip().lower()


def _is_json_mime(mime: str) -> bool:
    return mime == "application/json" or mime.endswith("+json")


def _placeholder_key(ph: str):
    m = re.search(r"\d+", ph)
    return (int(m.group(0)) if m else 0, ph)


# --- Stats ------------------------------------------------------------------------------------------------

class Stats:
    """Counters for the turn notices. Thread-safe; snapshot() returns a plain dict."""

    def __init__(self):
        self._lock = threading.Lock()
        self._n = {"model_calls": 0, "other_requests": 0, "masked": 0, "telemetry_blocked": 0,
                   "failed_closed": 0, "upstream_errors": 0, "ws_connections": 0, "kept_masked": 0}
        self._placeholders: set[str] = set()
        self._kept: set[str] = set()  # "<SECRET_N> (tool)": left literal in a shell/web tool call

    def record_request(self, model_call: bool, placeholders: list[str]) -> None:
        with self._lock:
            self._n["model_calls" if model_call else "other_requests"] += 1
            self._n["masked"] += len(placeholders)
            self._placeholders.update(placeholders)

    def _bump(self, key: str) -> None:
        with self._lock:
            self._n[key] += 1

    def record_telemetry_blocked(self) -> None:
        self._bump("telemetry_blocked")

    def record_failed_closed(self) -> None:
        self._bump("failed_closed")

    def record_upstream_error(self) -> None:
        self._bump("upstream_errors")

    def record_ws(self) -> None:
        self._bump("ws_connections")

    def record_kept(self, tool: str, placeholders: list[str]) -> None:
        with self._lock:
            self._n["kept_masked"] += len(placeholders)
            self._kept.update(f"{ph} ({tool})" for ph in placeholders)

    def snapshot(self) -> dict:
        with self._lock:
            return {**self._n, "placeholders": sorted(self._placeholders, key=_placeholder_key),
                    "kept": sorted(self._kept, key=_placeholder_key)}


# --- certificates -----------------------------------------------------------------------------------------

class CertAuthority:
    """The gateway CA (EC P-256, made with the openssl CLI on first use) and per-host leaf certificates.
    Key files 0600, directories 0700. Copilot trusts ca.pem through NODE_EXTRA_CA_CERTS.

    The CA carries a critical nameConstraints extension (permitted DNS subtrees, default githubcopilot.com):
    even if its key leaked, nothing it signs is valid for any other domain. A CA made with other (or no)
    constraints, e.g. by an older version, is replaced on ensure(); ca.constraints records what ca.pem has."""

    def __init__(self, ca_dir: Path, permitted=("githubcopilot.com",)):
        self.dir = Path(ca_dir)
        self.cert = self.dir / "ca.pem"
        self.key = self.dir / "ca.key"
        self.certs = self.dir / "certs"
        self.permitted = tuple(sorted({d.strip().strip(".").lower() for d in permitted if d.strip().strip(".")}))
        self._constraints = self.dir / "ca.constraints"
        self._lock = threading.Lock()

    def _openssl(self, *args) -> None:
        # umask 077: openssl writes keys with the default umask otherwise.
        r = subprocess.run(["openssl", *map(str, args)], capture_output=True, umask=0o077, timeout=60)
        if r.returncode:
            msg = r.stderr.decode("utf-8", errors="replace").strip()[-400:]
            raise RuntimeError(f"openssl {args[0]} failed: {msg}")

    def ensure(self) -> None:
        with self._lock:
            _private_dir(self.dir)
            with _file_lock(self.dir / ".lock"):
                want = "\n".join(self.permitted) + "\n"
                if self.cert.exists() and self.key.exists():
                    try:
                        have = self._constraints.read_text(encoding="utf-8")
                    except OSError:
                        have = None
                    if have == want:
                        os.chmod(self.key, 0o600)
                        return
                for h in self.permitted:
                    if not HOST_RX.match(h):
                        raise ValueError(f"not a DNS name for the CA's name constraints: {h!r}")
                nc = ("nameConstraints = critical, " + ", ".join(f"permitted;DNS:{h}" for h in self.permitted)
                      + "\n") if self.permitted else ""
                tag = f"{os.getpid()}.{secrets.token_hex(4)}"
                cfg, key, crt = (self.dir / f".{n}.{tag}.tmp" for n in ("ca.cnf", "ca.key", "ca.pem"))
                try:
                    cfg.write_text("[req]\ndistinguished_name = dn\nprompt = no\n"
                                   "[dn]\nO = Co-Co Mellum\nCN = Co-Co Mellum Live local CA\n"
                                   "[ca_ext]\nbasicConstraints = critical, CA:TRUE, pathlen:0\n"
                                   "keyUsage = critical, keyCertSign, cRLSign\n"
                                   "subjectKeyIdentifier = hash\n" + nc)
                    self._openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", key)
                    self._openssl("req", "-x509", "-new", "-config", cfg, "-extensions", "ca_ext", "-key", key,
                                  "-sha256", "-days", "3650", "-out", crt)
                    os.chmod(key, 0o600)
                    os.replace(key, self.key)
                    os.replace(crt, self.cert)
                    _write_private(self._constraints, want.encode("utf-8"))
                finally:
                    for p in (cfg, key, crt):
                        p.unlink(missing_ok=True)
                # Leaves of an older CA would no longer verify.
                if self.certs.exists():
                    for p in self.certs.iterdir():
                        p.unlink(missing_ok=True)

    def leaf(self, host: str) -> tuple[Path, Path]:
        """(cert, key) for host: SAN = host, EKU serverAuth, 365 days. Cached in certs/."""
        host = host.lower().rstrip(".")
        if not HOST_RX.match(host):
            raise ValueError(f"not a DNS host name: {host!r}")
        self.ensure()
        crt, key = self.certs / f"{host}.pem", self.certs / f"{host}.key"
        with self._lock:
            _private_dir(self.certs)
            with _file_lock(self.dir / ".lock"):
                try:
                    st = crt.stat()
                    if (key.exists() and time.time() - st.st_mtime < LEAF_MAX_AGE
                            and st.st_mtime >= self.cert.stat().st_mtime):
                        return crt, key
                except FileNotFoundError:
                    pass
                tag = f"{os.getpid()}.{secrets.token_hex(4)}"
                cfg, tkey, csr, tcrt = (self.certs / f".{host}.{tag}.{n}" for n in ("cnf", "key", "csr", "pem"))
                try:
                    cfg.write_text("[req]\ndistinguished_name = dn\nprompt = no\n"
                                   f"[dn]\nCN = {host}\n"
                                   "[leaf_ext]\nbasicConstraints = critical, CA:FALSE\n"
                                   "keyUsage = critical, digitalSignature\n"
                                   "extendedKeyUsage = serverAuth\n"
                                   f"subjectAltName = DNS:{host}\n"
                                   "subjectKeyIdentifier = hash\n"
                                   "authorityKeyIdentifier = keyid\n")
                    self._openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", tkey)
                    self._openssl("req", "-new", "-config", cfg, "-key", tkey, "-out", csr)
                    self._openssl("x509", "-req", "-in", csr, "-CA", self.cert, "-CAkey", self.key,
                                  "-set_serial", "0x" + secrets.token_hex(16), "-days", "365", "-sha256",
                                  "-extfile", cfg, "-extensions", "leaf_ext", "-out", tcrt)
                    os.chmod(tkey, 0o600)
                    os.replace(tkey, key)
                    os.replace(tcrt, crt)
                finally:
                    for p in (cfg, tkey, csr, tcrt):
                        p.unlink(missing_ok=True)
                return crt, key


# --- decompression ----------------------------------------------------------------------------------------

class _ZBuf(ctypes.Structure):
    _fields_ = [("ptr", ctypes.c_void_p), ("size", ctypes.c_size_t), ("pos", ctypes.c_size_t)]


_zstd_lib = None
_zstd_lock = threading.Lock()


def _libzstd():
    global _zstd_lib
    with _zstd_lock:
        if _zstd_lib is None:
            lib = ctypes.CDLL("libzstd.so.1")
            lib.ZSTD_createDStream.restype = ctypes.c_void_p
            lib.ZSTD_freeDStream.argtypes = [ctypes.c_void_p]
            lib.ZSTD_initDStream.argtypes = [ctypes.c_void_p]
            lib.ZSTD_initDStream.restype = ctypes.c_size_t
            lib.ZSTD_decompressStream.argtypes = [ctypes.c_void_p, ctypes.POINTER(_ZBuf), ctypes.POINTER(_ZBuf)]
            lib.ZSTD_decompressStream.restype = ctypes.c_size_t
            lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
            lib.ZSTD_isError.restype = ctypes.c_uint
            lib.ZSTD_getErrorName.argtypes = [ctypes.c_size_t]
            lib.ZSTD_getErrorName.restype = ctypes.c_char_p
            lib.ZSTD_DStreamOutSize.restype = ctypes.c_size_t
            _zstd_lib = lib
        return _zstd_lib


def _zstd_ctypes(body: bytes) -> bytes:
    lib = _libzstd()
    ds = lib.ZSTD_createDStream()
    if not ds:
        raise MemoryError("ZSTD_createDStream failed")
    try:
        r = lib.ZSTD_initDStream(ds)
        if lib.ZSTD_isError(r):
            raise ValueError(f"zstd: {lib.ZSTD_getErrorName(r).decode()}")
        src = ctypes.create_string_buffer(body, len(body))
        out_size = lib.ZSTD_DStreamOutSize()
        dst = ctypes.create_string_buffer(out_size)
        inb = _ZBuf(ctypes.cast(src, ctypes.c_void_p), len(body), 0)
        chunks, total, ret = [], 0, 1
        while True:
            outb = _ZBuf(ctypes.cast(dst, ctypes.c_void_p), out_size, 0)
            ret = lib.ZSTD_decompressStream(ds, ctypes.byref(outb), ctypes.byref(inb))
            if lib.ZSTD_isError(ret):
                raise ValueError(f"zstd: {lib.ZSTD_getErrorName(ret).decode()}")
            if outb.pos:
                chunks.append(dst.raw[:outb.pos])
                total += outb.pos
                if total > MAX_DECOMPRESSED:
                    raise ValueError("zstd: decompressed body too large")
            # Done when all input is consumed and the decoder did not fill the output (nothing left inside).
            if inb.pos >= inb.size and outb.pos < outb.size:
                break
        if ret != 0:
            raise ValueError("zstd: truncated frame")
        return b"".join(chunks)
    finally:
        lib.ZSTD_freeDStream(ds)


def _zstd_cli(body: bytes) -> bytes:
    """zstd -dc, its output read in pieces so a zip bomb is stopped at MAX_DECOMPRESSED, not buffered whole."""
    p = subprocess.Popen(["zstd", "-dc", "-q"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL)

    def feed() -> None:
        with contextlib.suppress(OSError):  # BrokenPipeError when zstd fails or is killed early
            p.stdin.write(body)
        with contextlib.suppress(OSError):
            p.stdin.close()

    writer = threading.Thread(target=feed, daemon=True)
    writer.start()
    timer = threading.Timer(60, p.kill)
    timer.start()
    out = bytearray()
    try:
        while piece := p.stdout.read(65536):
            out += piece
            if len(out) > MAX_DECOMPRESSED:
                p.kill()
                raise ValueError("zstd: decompressed body too large")
    finally:
        code = p.wait()
        timer.cancel()
        writer.join()
        p.stdout.close()
    if code:
        raise ValueError(f"zstd -dc failed (exit {code})")
    return bytes(out)


def _zstd(body: bytes) -> bytes:
    try:
        lib = _libzstd()
    except OSError:
        lib = None
    if lib is not None:
        return _zstd_ctypes(body)  # a corrupt body raises ValueError here; no point retrying with the CLI
    try:
        return _zstd_cli(body)
    except FileNotFoundError as e:
        raise ValueError("zstd body but neither libzstd.so.1 nor the zstd CLI is available") from e


def _inflate(body: bytes, wbits: int) -> bytes:
    """Bounded inflate. gzip may hold several members back to back; each one is decoded."""
    out = bytearray()
    while True:
        d = zlib.decompressobj(wbits)
        out += d.decompress(body, MAX_DECOMPRESSED - len(out) + 1)
        if d.unconsumed_tail or len(out) > MAX_DECOMPRESSED:
            raise ValueError("decompressed body too large")
        out += d.flush()
        if not d.eof:
            raise ValueError("truncated compressed body")
        body = d.unused_data
        if not (wbits > zlib.MAX_WBITS and body.strip(b"\0")):
            return bytes(out)


def decompress(body: bytes, encoding: str) -> bytes:
    """Undo Content-Encoding (a comma list is undone right to left). Unknown encodings raise ValueError,
    so the caller fails closed."""
    codings = [c.strip().lower() for c in (encoding or "").split(",") if c.strip()]
    for c in reversed(codings):
        try:
            if c == "identity":
                continue
            if c == "zstd":
                body = _zstd(body)
            elif c in ("gzip", "x-gzip"):
                body = _inflate(body, 16 + zlib.MAX_WBITS) if body else body
            elif c == "deflate":
                try:
                    body = _inflate(body, zlib.MAX_WBITS)   # zlib-wrapped, as the RFC says
                except zlib.error:
                    body = _inflate(body, -zlib.MAX_WBITS)  # raw deflate, as some servers send
            else:
                raise ValueError(f"unsupported Content-Encoding {c!r}")
        except (zlib.error, EOFError) as e:
            raise ValueError(f"cannot decode {c} body: {e}") from e
    return body


# --- HTTP/1.1 plumbing ------------------------------------------------------------------------------------

class _Reader:
    """Buffered reads over a (TLS) socket. Own buffer instead of makefile(), so leftover bytes survive the
    switch to WebSocket framing and select() can be combined with a buffered check."""

    def __init__(self, sock):
        self.sock = sock
        self.buf = bytearray()

    def _fill(self) -> bool:
        data = self.sock.recv(65536)
        if not data:
            return False
        self.buf += data
        return True

    def pending(self) -> bool:
        return bool(self.buf) or (isinstance(self.sock, ssl.SSLSocket) and self.sock.pending() > 0)

    def readline(self, limit: int = MAX_HEAD) -> bytes:
        start = 0
        while True:
            i = self.buf.find(b"\n", start)
            if i >= 0:
                line = bytes(self.buf[:i + 1])
                del self.buf[:i + 1]
                return line
            if len(self.buf) > limit:
                raise _BadRequest("line too long")
            start = len(self.buf)
            if not self._fill():
                line = bytes(self.buf)
                self.buf.clear()
                return line

    def read_exact(self, n: int, eof_ok: bool = False) -> bytes | None:
        while len(self.buf) < n:
            if not self._fill():
                if eof_ok and not self.buf:
                    return None
                raise ConnectionError("connection closed mid-message")
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def read_some(self, n: int = 65536) -> bytes:
        if self.buf:
            out = bytes(self.buf[:n])
            del self.buf[:n]
            return out
        return self.sock.recv(n)


def _parse_head_lines(lines: list[str]):
    start = lines[0]
    headers: list[tuple[str, str]] = []
    for s in lines[1:]:
        if s[:1] in (" ", "\t"):  # obsolete line folding
            if not headers:
                raise _BadRequest("bad header folding")
            headers[-1] = (headers[-1][0], headers[-1][1] + " " + s.strip())
            continue
        name, sep, value = s.partition(":")
        if not sep or not name or name != name.strip():
            raise _BadRequest(f"bad header line {s[:40]!r}")
        headers.append((name, value.strip()))
    return start, headers


def _read_head(reader: _Reader):
    """(start line, [(name, value)]) or None on a clean close before the next message."""
    line = reader.readline()
    while line in (b"\r\n", b"\n"):  # stray CRLF between messages is allowed
        line = reader.readline()
    if not line:
        return None
    lines, total = [line.decode("latin-1").rstrip("\r\n")], len(line)
    while True:
        line = reader.readline()
        total += len(line)
        if total > MAX_HEAD:
            raise _BadRequest("header section too large")
        if not line:
            raise ConnectionError("connection closed in the header section")
        if line in (b"\r\n", b"\n"):
            break
        lines.append(line.decode("latin-1").rstrip("\r\n"))
    return _parse_head_lines(lines)


def _framing(headers, request: bool) -> tuple[str, int]:
    """("chunked"|"length"|"close"|"none", length). Transfer-Encoding wins over Content-Length."""
    te = [t.strip().lower() for k, v in headers if k.lower() == "transfer-encoding" for t in v.split(",")
          if t.strip()]
    if te:
        if te[-1] != "chunked" or any(t not in ("chunked", "identity") for t in te):
            raise _BadRequest(f"unsupported Transfer-Encoding {te}")
        return "chunked", 0
    cls = {v.strip() for k, v in headers if k.lower() == "content-length"}
    if cls:
        if len(cls) != 1 or not next(iter(cls)).isdigit():
            raise _BadRequest("bad Content-Length")
        n = int(next(iter(cls)))
        return ("length", n) if n else ("none", 0)
    return ("none", 0) if request else ("close", 0)


_CHUNK_SIZE = re.compile(rb"[0-9A-Fa-f]{1,16}")


def _iter_body(reader: _Reader, kind: str, length: int = 0):
    """Body bytes as they arrive (chunk boundaries are not preserved)."""
    if kind == "length":
        left = length
        while left:
            d = reader.read_some(min(left, 65536))
            if not d:
                raise ConnectionError("connection closed mid-body")
            left -= len(d)
            yield d
    elif kind == "chunked":
        while True:
            line = reader.readline(4096)
            if not line:
                raise ConnectionError("connection closed mid-body")
            size_s = line.split(b";", 1)[0].strip()
            if not _CHUNK_SIZE.fullmatch(size_s):
                raise _BadRequest(f"bad chunk size {size_s[:20]!r}")
            size = int(size_s, 16)
            if size == 0:
                while True:  # trailers are dropped
                    t = reader.readline()
                    if t in (b"\r\n", b"\n", b""):
                        return
            left = size
            while left:
                d = reader.read_some(min(left, 65536))
                if not d:
                    raise ConnectionError("connection closed mid-chunk")
                left -= len(d)
                yield d
            if reader.readline(16).strip():
                raise _BadRequest("chunk not followed by CRLF")
    elif kind == "close":
        while True:
            try:
                d = reader.read_some()
            except ssl.SSLEOFError:  # ragged EOF ends a close-delimited body too
                return
            if not d:
                return
            yield d


def _read_body(reader: _Reader, kind: str, length: int = 0, limit: int = MAX_BODY) -> bytes:
    if kind == "length" and length > limit:
        raise _BadRequest(f"body of {length} bytes is over the {limit} byte limit")
    out = bytearray()
    for d in _iter_body(reader, kind, length):
        out += d
        if len(out) > limit:
            raise _BadRequest(f"body over the {limit} byte limit")
    return bytes(out)


def _head_bytes(start: str, headers) -> bytes:
    return (start + "\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers) + "\r\n").encode("latin-1")


def _drop_hop(headers, extra=()) -> list[tuple[str, str]]:
    """Headers without hop-by-hop ones (incl. those named in Connection and every Proxy-*)."""
    drop = HOP_BY_HOP | _htokens(headers, "connection") | {e.lower() for e in extra}
    return [(k, v) for k, v in headers if k.lower() not in drop and not k.lower().startswith("proxy-")]


# --- WebSocket (RFC 6455) ---------------------------------------------------------------------------------

def _xor(data: bytes, key: bytes) -> bytes:
    n = len(data)
    if not n:
        return b""
    k = (key * (n // 4 + 1))[:n]
    return (int.from_bytes(data, "big") ^ int.from_bytes(k, "big")).to_bytes(n, "big")


def _ws_encode(opcode: int, payload: bytes, mask: bool, fin: bool = True) -> bytes:
    b0 = (0x80 if fin else 0) | opcode
    mbit = 0x80 if mask else 0
    n = len(payload)
    if n < 126:
        head = bytes([b0, mbit | n])
    elif n < 65536:
        head = bytes([b0, mbit | 126]) + struct.pack(">H", n)
    else:
        head = bytes([b0, mbit | 127]) + struct.pack(">Q", n)
    if mask:
        key = os.urandom(4)  # a fresh key per frame, as the RFC requires
        return head + key + _xor(payload, key)
    return head + payload


class _WSClose(Exception):
    def __init__(self, code: int, reason: str):
        super().__init__(f"{code} {reason}")
        self.code, self.reason = code, reason


def _ws_read(reader: _Reader):
    """(fin, rsv, opcode, payload) or None on a clean close."""
    h = reader.read_exact(2, eof_ok=True)
    if h is None:
        return None
    b0, b1 = h
    n = b1 & 0x7F
    if n == 126:
        n = struct.unpack(">H", reader.read_exact(2))[0]
    elif n == 127:
        n = struct.unpack(">Q", reader.read_exact(8))[0]
    if n > MAX_WS_MESSAGE:
        raise _WSClose(1009, "frame too large")
    key = reader.read_exact(4) if b1 & 0x80 else None
    payload = reader.read_exact(n) if n else b""
    if key:
        payload = _xor(payload, key)
    return bool(b0 & 0x80), (b0 >> 4) & 7, b0 & 0x0F, payload


def _close_payload(code: int, reason: str) -> bytes:
    return struct.pack(">H", code) + reason.encode("utf-8")[:120]


# --- the proxy --------------------------------------------------------------------------------------------

def _parse_proxy(url: str) -> tuple[str, int, str | None]:
    u = urlsplit(url if "://" in url else "http://" + url)
    if u.scheme != "http" or not u.hostname:
        raise ValueError(f"upstream proxy must be http://host:port, got {u.scheme}://")
    auth = None
    if u.username is not None:
        auth = base64.b64encode(f"{unquote(u.username)}:{unquote(u.password or '')}".encode()).decode()
    return u.hostname, u.port or 8080, auth


def _split_hostport(target: str) -> tuple[str, int]:
    if target.startswith("["):
        host, _, rest = target[1:].partition("]")
        port = rest.lstrip(":")
    else:
        host, _, port = target.rpartition(":")
    # "host." is the same host: without the trailing dot it would miss the MITM suffixes (a blind tunnel).
    host = host.lower().rstrip(".")
    if not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError(f"bad CONNECT target {target[:80]!r}")
    return host, int(port)


class _Upstream:
    """One upstream TLS connection per client connection, reconnected when it went away."""

    def __init__(self, proxy: LiveProxy, host: str, port: int):
        self.proxy, self.host, self.port = proxy, host, port
        self.sock: ssl.SSLSocket | None = None
        self.reader: _Reader | None = None

    def connect(self) -> None:
        raw = self.proxy._open_raw(self.host, self.port)
        try:
            tls = self.proxy._upstream_context().wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise
        tls.settimeout(IDLE_TIMEOUT)
        self.sock, self.reader = tls, _Reader(tls)

    def _stale(self) -> bool:
        # An idle keep-alive connection that is readable has been closed (or got garbage) by the server.
        if self.reader.pending():
            return True
        r, _, _ = select.select([self.sock], [], [], 0)
        return bool(r)

    def request(self, data: bytes, idempotent: bool = False):
        """Send one request, return the first final response head (1xx except 101 skipped).

        A reused keep-alive connection may turn out dead; then the request is retried once on a fresh one,
        but only when that cannot send it twice: the send itself failed, or the method is idempotent and
        no response byte came. A POST /responses that was fully sent is never re-sent (the server may
        already be working on it: a duplicate premium model call), and a timeout is never retried."""
        for attempt in (0, 1):
            fresh = self.sock is None or self._stale()
            if fresh:
                self.close()
                self.connect()
            sent = answered = False
            try:
                self.sock.sendall(data)
                sent = True
                while True:
                    head = _read_head(self.reader)
                    if head is None:
                        raise ConnectionError("upstream closed the connection")
                    answered = True
                    code = _status_code(head[0])
                    if code == 101 or not 100 <= code < 200:
                        return head
            except (OSError, ConnectionError) as e:
                self.close()
                safe = not sent or (idempotent and not answered)
                if fresh or attempt or isinstance(e, TimeoutError) or not safe:
                    raise

    def close(self) -> None:
        if self.sock is not None:
            with contextlib.suppress(OSError):
                self.sock.close()
        self.sock = self.reader = None


def _status_code(status_line: str) -> int:
    parts = status_line.split(None, 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/1.") or not parts[1].isdigit():
        raise ConnectionError(f"bad status line {status_line[:60]!r}")
    return int(parts[1])


class _NullVault:
    """Restores nothing: for answers to requests that carried no body and had no project to go with."""

    def restore_text(self, text, json_escape=False, allowed=None):
        return text

    def restore_json(self, obj, allowed=None):
        return obj


_NULL_VAULT = _NullVault()
_body_ids = itertools.count(1)  # shared by every LiveProxy of the process: with the pid, ids never repeat


class LiveProxy:
    def __init__(self, vault, stats: Stats, ca_dir: Path, log_dir: Path, token: str | None = None,
                 telemetry: str = "block", scan_gate=None, upstream_ssl: ssl.SSLContext | None = None,
                 upstream_addr=None, upstream_proxy: str | None = None,
                 mitm_suffixes=(".githubcopilot.com",), scan_wait: float | None = None):
        if telemetry not in ("block", "mask"):
            raise ValueError(f"telemetry must be 'block' or 'mask', got {telemetry!r}")
        self.vault, self.stats = vault, stats
        self.mitm_suffixes = tuple(s.lower() for s in mitm_suffixes)
        self.ca = CertAuthority(Path(ca_dir), permitted=[s.lstrip(".") for s in self.mitm_suffixes])
        self.log_dir = Path(log_dir)
        self.token = token
        self.telemetry = telemetry
        self.scan_gate = scan_gate
        self.upstream_ssl = upstream_ssl
        self.upstream_addr = upstream_addr
        self.upstream_proxy = _parse_proxy(upstream_proxy) if upstream_proxy else None
        self.scan_wait = float(scan_wait if scan_wait is not None else os.environ.get("MPG_LIVE_SCAN_WAIT") or 60)
        self.log_bodies = os.environ.get("MPG_LIVE_LOG_BODIES", "1") != "0"
        self.port: int | None = None
        self.log_path: Path | None = None
        self.bodies_dir = self.log_dir / "live-bodies"
        self._listener: socket.socket | None = None
        self._stopping = False
        self._lock = threading.Lock()
        self._log_lock = threading.Lock()
        self._log_file = None
        self._conns: set = set()
        self._server_ctx: dict[str, ssl.SSLContext] = {}
        self._client_ctx: ssl.SSLContext | None = None

    # --- lifecycle -------------------------------------------------------------------------------------

    def start(self) -> int:
        self.ca.ensure()
        _private_dir(self.log_dir)
        self.log_path = self.log_dir / f"live-{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}.jsonl"
        fd = os.open(self.log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self._log_file = os.fdopen(fd, "a", encoding="utf-8")
        if self.log_bodies:
            _private_dir(self.bodies_dir)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        s.listen(128)
        self._listener = s
        self.port = s.getsockname()[1]
        threading.Thread(target=self._accept_loop, daemon=True, name="live-mitm").start()
        self._log(kind="start", port=self.port, telemetry=self.telemetry, mitm=list(self.mitm_suffixes))
        return self.port

    def stop(self) -> None:
        self._stopping = True
        if self._listener is not None:
            with contextlib.suppress(OSError):
                self._listener.shutdown(socket.SHUT_RDWR)  # wakes the blocked accept()
            with contextlib.suppress(OSError):
                self._listener.close()
        with self._lock:
            conns = list(self._conns)
        for c in conns:
            with contextlib.suppress(OSError):
                c.shutdown(socket.SHUT_RDWR)
            with contextlib.suppress(OSError):
                c.close()
        with self._log_lock:
            if self._log_file is not None:
                self._log_file.close()
                self._log_file = None

    @property
    def proxy_url(self) -> str:
        if self.token is None:
            return f"http://127.0.0.1:{self.port}"
        return f"http://mpg:{self.token}@127.0.0.1:{self.port}"

    def _track(self, s) -> None:
        with self._lock:
            self._conns.add(s)

    def _untrack(self, s) -> None:
        with self._lock:
            self._conns.discard(s)

    def _spawn(self, c) -> None:
        threading.Thread(target=self._handle_client, args=(c,), daemon=True, name="live-mitm-conn").start()

    def _accept_loop(self) -> None:
        # Only stop() ends this loop. A transient accept() error (EMFILE, ENFILE, ENOBUFS, ECONNABORTED) or
        # "can't start new thread" must not kill it: the listener stays bound, so Copilot's CONNECTs would
        # queue in the backlog unanswered for the rest of the session.
        last = (None, 0.0)  # (error, time) of the last logged error: log a burst once, not every 0.1 s
        while not self._stopping:
            try:
                c, _ = self._listener.accept()
            except OSError as e:
                if self._stopping or self._listener.fileno() < 0:
                    return
                now = time.monotonic()
                if e.errno != last[0] or now - last[1] > 10:
                    self._log(kind="error", error=f"accept: {type(e).__name__}: {e}"[:300])
                    last = (e.errno, now)
                if e.errno not in (errno.ECONNABORTED, errno.EINTR):
                    time.sleep(0.1)  # out of fds/buffers: give connections time to close
                continue
            self._track(c)
            try:
                self._spawn(c)
            except RuntimeError as e:
                self._untrack(c)
                with contextlib.suppress(OSError):
                    c.close()
                self._log(kind="error", error=f"connection thread: {e}"[:300])
                time.sleep(0.1)

    # --- logging ---------------------------------------------------------------------------------------

    def _log(self, **entry) -> None:
        line = json.dumps({"ts": round(time.time(), 3), **entry}, ensure_ascii=True)
        with self._log_lock:
            if self._log_file is not None:
                self._log_file.write(line + "\n")
                self._log_file.flush()

    def _save_body(self, rid: str, suffix: str, data: bytes) -> None:
        if not self.log_bodies or not data:
            return
        with contextlib.suppress(OSError):
            _write_private(self.bodies_dir / f"{rid}{suffix}", data)

    def _append_body(self, rid: str, suffix: str, data: bytes) -> None:
        if not self.log_bodies or not data:
            return
        with contextlib.suppress(OSError):
            fd = os.open(self.bodies_dir / f"{rid}{suffix}", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "ab") as f:
                f.write(data)

    def _new_id(self) -> str:
        """Body file names: unique across gateway processes, which all write to the same live-bodies/."""
        return f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}-{next(_body_ids):05d}"

    # --- TLS contexts / upstream -----------------------------------------------------------------------

    def _server_context(self, host: str) -> ssl.SSLContext:
        with self._lock:
            ctx = self._server_ctx.get(host)
        if ctx is None:
            cert, key = self.ca.leaf(host)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(cert, key)
            ctx.set_alpn_protocols(["http/1.1"])  # no HTTP/2: we speak HTTP/1.1 only
            with self._lock:
                self._server_ctx[host] = ctx
        return ctx

    def _upstream_context(self) -> ssl.SSLContext:
        if self.upstream_ssl is not None:
            return self.upstream_ssl
        with self._lock:
            if self._client_ctx is None:
                ctx = ssl.create_default_context()
                extra = os.environ.get("NODE_EXTRA_CA_CERTS")  # e.g. a corporate proxy's CA, as Node would use
                if extra and os.path.isfile(extra):
                    with contextlib.suppress(ssl.SSLError, OSError):
                        ctx.load_verify_locations(extra)
                ctx.set_alpn_protocols(["http/1.1"])
                self._client_ctx = ctx
            return self._client_ctx

    def _open_raw(self, host: str, port: int) -> socket.socket:
        """A TCP connection to host:port, through the upstream proxy when one is configured."""
        if self.upstream_proxy is not None:
            phost, pport, auth = self.upstream_proxy
            s = socket.create_connection((phost, pport), timeout=CONNECT_TIMEOUT)
            try:
                hdrs = [("Host", f"{host}:{port}")] + ([("Proxy-Authorization", f"Basic {auth}")] if auth else [])
                s.sendall(_head_bytes(f"CONNECT {host}:{port} HTTP/1.1", hdrs))
                r = _Reader(s)
                head = _read_head(r)
                if head is None or _status_code(head[0]) != 200:
                    raise ConnectionError(f"upstream proxy refused CONNECT: {head[0] if head else 'closed'}")
                if r.buf:
                    raise ConnectionError("upstream proxy sent data before the tunnel was up")
            except BaseException:
                s.close()
                raise
        else:
            addr = self.upstream_addr(host, port) if self.upstream_addr else (host, port)
            s = socket.create_connection(addr, timeout=CONNECT_TIMEOUT)
        s.settimeout(IDLE_TIMEOUT)
        return s

    def _is_mitm(self, host: str) -> bool:
        for s in self.mitm_suffixes:
            if s.startswith("."):
                if host.endswith(s) or host == s[1:]:
                    return True
            elif host == s or host.endswith("." + s):
                return True
        return False

    def _authorized(self, headers) -> bool:
        if self.token is None:
            return True
        for k, v in headers:
            if k.lower() != "proxy-authorization":
                continue
            scheme, _, cred = v.strip().partition(" ")
            if scheme.lower() != "basic":
                continue
            try:
                _user, _, pw = base64.b64decode(cred.strip(), validate=True).decode("utf-8").partition(":")
            except ValueError:
                continue
            if hmac.compare_digest(pw.encode(), self.token.encode()):
                return True
        return False

    # --- client connections ----------------------------------------------------------------------------

    def _read_connect_head(self, sock: socket.socket):
        """The CONNECT request head. Bytes after it stay in the kernel buffer (MSG_PEEK), so an eager
        client's TLS ClientHello is not swallowed."""
        buf = b""
        while True:
            data = sock.recv(65536, socket.MSG_PEEK)
            if not data:
                return None
            both = buf + data
            ends = [i + len(t) for t in (b"\r\n\r\n", b"\n\n") if (i := both.find(t)) >= 0]
            if ends:
                end = min(ends)
                need = end - len(buf)
                while need:
                    got = sock.recv(need)
                    if not got:
                        return None
                    buf += got
                    need -= len(got)
                break
            buf += sock.recv(len(data))
            if len(buf) > MAX_HEAD:
                raise _BadRequest("CONNECT head too large")
        lines = [ln.rstrip("\r") for ln in buf.decode("latin-1").split("\n")]
        return _parse_head_lines([ln for ln in lines if ln])

    def _handle_client(self, sock: socket.socket) -> None:
        try:
            sock.settimeout(IDLE_TIMEOUT)
            try:
                head = self._read_connect_head(sock)
            except _BadRequest:
                sock.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            if head is None:
                return
            start, headers = head
            parts = start.split()
            if len(parts) != 3:
                sock.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            method, target, _version = parts
            if method.upper() != "CONNECT":
                # Plain-HTTP proxying would bypass masking for http:// URLs; Copilot only uses HTTPS.
                sock.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nContent-Length: 0\r\n"
                             b"Connection: close\r\n\r\n")
                self._log(kind="proxy", method=method, status=405)
                return
            if not self._authorized(headers):
                sock.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                             b"Proxy-Authenticate: Basic realm=\"co-co-mellum-live\"\r\n"
                             b"Content-Length: 0\r\nConnection: close\r\n\r\n")
                self._log(kind="proxy", method=method, target=target, status=407)
                return
            try:
                host, port = _split_hostport(target)
            except ValueError:
                sock.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            if self._is_mitm(host):
                self._mitm(sock, host, port)
            else:
                self._tunnel(sock, host, port)
        except (ConnectionError, TimeoutError, ssl.SSLEOFError, _ClientGone):
            pass  # the peer went away or idled out
        except Exception as e:  # noqa: BLE001 - a thread must never die silently
            self._log(kind="error", error=f"{type(e).__name__}: {e}"[:500])
        finally:
            self._untrack(sock)
            with contextlib.suppress(OSError):
                sock.close()  # a no-op once _mitm wrapped it: the TLS socket owns the fd then

    def _tunnel(self, sock: socket.socket, host: str, port: int) -> None:
        t0 = time.monotonic()
        try:
            up = self._open_raw(host, port)
        except OSError as e:
            self.stats.record_upstream_error()
            self._log(kind="tunnel", host=host, port=port, status=502, error=f"{type(e).__name__}: {e}"[:300])
            sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        self._track(up)
        counts = {"up": 0, "down": 0}

        def pipe(src, dst, key):
            try:
                while True:
                    d = src.recv(65536)
                    if not d:
                        break
                    dst.sendall(d)
                    counts[key] += len(d)
            except OSError:
                pass
            finally:
                with contextlib.suppress(OSError):
                    dst.shutdown(socket.SHUT_WR)  # half-close: the other direction may still be talking

        try:
            sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            t = threading.Thread(target=pipe, args=(sock, up, "up"), daemon=True)
            t.start()
            pipe(up, sock, "down")
            t.join(IDLE_TIMEOUT)
        finally:
            self._untrack(up)
            up.close()
            self._log(kind="tunnel", host=host, port=port, bytes_up=counts["up"], bytes_down=counts["down"],
                      ms=round((time.monotonic() - t0) * 1000))

    def _mitm(self, sock: socket.socket, host: str, port: int) -> None:
        try:
            ctx = self._server_context(host)
        except (ValueError, RuntimeError, OSError) as e:
            self._log(kind="tls", host=host, error=f"{type(e).__name__}: {e}"[:300])
            sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        self._untrack(sock)
        tls = ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)  # detaches sock
        self._track(tls)
        # From here on this method owns the client connection: however it ends (client gone, idle timeout,
        # a bug), the TLS socket is closed, so the fd is freed and the client sees the connection end.
        up = _Upstream(self, host, port)
        try:
            try:
                tls.do_handshake()
            except (ssl.SSLError, OSError) as e:
                self._log(kind="tls", host=host, error=f"client TLS handshake failed: {e}"[:300])
                return
            client = _Reader(tls)
            # Placeholders that went upstream on this connection, per project vault: only these are restored
            # in its answers. Responses requests carry the whole history, so everything the model may echo
            # was sent here.
            sent: dict[int, set[str]] = {}
            while not self._stopping:
                try:
                    req = _read_head(client)
                except _BadRequest as e:
                    self._respond(tls, 400, {"error": {"type": "mpg_bad_request", "message": str(e)}}, False)
                    break
                if req is None or not self._serve(tls, client, up, host, req, sent):
                    break
        finally:
            up.close()
            self._untrack(tls)
            with contextlib.suppress(OSError):
                tls.close()

    # --- one request -----------------------------------------------------------------------------------

    def _respond(self, csock, status: int, obj: dict, keep: bool, reason: str = "") -> None:
        data = _dump_json(obj)
        reason = reason or {200: "OK", 400: "Bad Request", 502: "Bad Gateway"}.get(status, "Error")
        hdrs = [("Content-Type", "application/json"), ("Content-Length", str(len(data)))]
        if not keep:
            hdrs.append(("Connection", "close"))
        try:
            csock.sendall(_head_bytes(f"HTTP/1.1 {status} {reason}", hdrs) + data)
        except OSError as e:
            raise _ClientGone() from e

    def _wait_scans(self) -> None:
        g = self.scan_gate
        if g is None:
            return
        ok = g.wait(self.scan_wait) if hasattr(g, "wait") else g(self.scan_wait)
        if not ok:
            self._log(kind="warn", note=f"repo scan still running after {self.scan_wait:g}s; masking with what is known")

    def _restorer(self, vault, sent: set[str], rid) -> StreamRestorer:
        """A StreamRestorer for one answer: only placeholders sent on this connection, never into shell/web
        tool calls (live_stream.DEFAULT_NO_RESTORE_TOOLS); what stays literal is counted and logged."""
        def kept(tool: str, phs: list[str]) -> None:
            self.stats.record_kept(tool, phs)
            self._log(kind="kept", id=rid, tool=tool, placeholders=phs)
        return StreamRestorer(vault, sent, on_kept=kept)

    def _vault_for(self, headers):
        """The vault of the project this request belongs to (live_vault.VaultSet.resolve), from Copilot's
        session id headers. A plain Vault (tests, single-vault use) serves every request."""
        if not hasattr(self.vault, "resolve"):
            return self.vault
        ids = [v.strip() for v in (_hget(headers, "x-client-session-id"), _hget(headers, "x-interaction-id")) if v]
        return self.vault.resolve(ids)

    def _mask_request(self, body: bytes, headers, vault) -> tuple[bytes, list[str], bool]:
        """(body to forward, placeholders used, is JSON). Raises on anything unexpected: the caller fails
        closed and forwards nothing."""
        plain = decompress(body, _hget(headers, "content-encoding", "")) if body else b""
        if not plain:
            return b"", [], False
        self._wait_scans()
        text = plain.decode("utf-8")  # strict: a non-UTF-8 body can't be masked reliably
        mime = _mime(headers)
        if mime in NDJSON_TYPES:
            lines = []
            for line in text.split("\n"):
                try:
                    lines.append((line, json.loads(line) if line.strip() else None, True))
                except ValueError:
                    lines.append((line, None, False))
            # First pass over every line (as mask_json does within one document): a value the detector
            # finds in a later line is masked in the earlier ones too.
            for line, obj, ok in lines:
                if ok:
                    vault.learn_json(obj)
                else:
                    vault.learn_text(line)
            out, used = [], []
            for line, obj, ok in lines:
                if not line.strip():
                    out.append(line)
                    continue
                if not ok:
                    masked, phs = vault.mask_text(line)
                else:
                    mobj, phs = vault.mask_json(obj)
                    masked = _dump_json(mobj).decode("utf-8", errors="surrogatepass") if phs else line
                out.append(masked)
                used += phs
            return ("\n".join(out).encode("utf-8") if used else plain), used, True
        if _is_json_mime(mime) or (not mime and text.lstrip()[:1] in ("{", "[")):
            obj = json.loads(text)  # broken JSON under a JSON type: fail closed
            masked, used = vault.mask_json(obj)
            return (_dump_json(masked) if used else plain), used, True
        masked, used = vault.mask_text(text)
        return (masked.encode("utf-8") if used else plain), used, False

    def _serve(self, csock, creader: _Reader, up: _Upstream, host: str, req, sent_by_vault: dict) -> bool:
        """Handle one request on a MITM connection. Returns whether the client connection stays open."""
        start, headers = req
        parts = start.split()
        if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
            self._respond(csock, 400, {"error": {"type": "mpg_bad_request", "message": "bad request line"}}, False)
            return False
        method, target, version = parts
        path = target.split("?", 1)[0]
        keep = version == "HTTP/1.1" and "close" not in _htokens(headers, "connection")
        is_ws = "websocket" in _htokens(headers, "upgrade") and "upgrade" in _htokens(headers, "connection")
        rid, t0 = self._new_id(), time.monotonic()
        entry = {"kind": "http", "id": rid, "host": host, "method": method, "path": path}

        def done(**kw):
            self._log(**{**entry, **kw, "ms": round((time.monotonic() - t0) * 1000)})

        try:
            if "100-continue" in _htokens(headers, "expect"):
                csock.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
            kind, length = _framing(headers, request=True)
            body = _read_body(creader, kind, length)
        except _BadRequest as e:
            done(status=400, error=str(e))
            self._respond(csock, 400, {"error": {"type": "mpg_bad_request", "message": str(e)}}, False)
            return False  # the body was not (fully) read: the connection can't be reused

        # Telemetry carries file contents and secrets: answer it ourselves, never forward.
        if host.startswith("telemetry.") and self.telemetry == "block":
            n = _count_items(body, headers)
            self.stats.record_telemetry_blocked()
            done(kind="telemetry", status=200, items=n, req_bytes=len(body))
            self._respond(csock, 200, {"itemsReceived": n, "itemsAccepted": n, "errors": []}, keep)
            return keep

        vault = self._vault_for(headers)
        if vault is None:
            # Something to mask, but no vault to mask it with: several projects are open and the request
            # can't be tied to one, or a project's vault could not be opened. Don't guess.
            if body or is_ws:
                self.stats.record_failed_closed()
                done(status=502, error="failed closed: no usable project vault (several projects open, "
                                       "or a project's vault could not be opened)")
                self._respond(csock, 502, {"error": {
                    "type": "mpg_failed_closed",
                    "message": "Co-Co Mellum Live did not forward this request: it has no usable project "
                               "vault for it (several projects open, or a project's vault could not be "
                               "opened)."}}, keep)
                return keep
            vault = _NULL_VAULT  # nothing goes up, so nothing may come back restored
        sent = sent_by_vault.setdefault(id(vault), set())
        if getattr(vault, "path", None):
            entry["vault"] = Path(vault.path).name

        try:
            out_body, placeholders, is_json = self._mask_request(body, headers, vault)
        except Exception as e:  # noqa: BLE001 - fail closed on anything
            self.stats.record_failed_closed()
            done(status=502, error=f"failed closed: {type(e).__name__}: {e}"[:300])
            self._respond(csock, 502, {"error": {
                "type": "mpg_failed_closed",
                "message": f"Co-Co Mellum Live did not forward this request: it could not be masked "
                           f"({type(e).__name__})."}}, keep)
            return keep

        fwd = _drop_hop(headers, ("content-length", "content-encoding", "accept-encoding", "expect",
                                  "sec-websocket-extensions"))
        if is_ws:
            fwd += [("Connection", "Upgrade"), ("Upgrade", "websocket")]
        fwd.append(("Accept-Encoding", "identity"))
        if out_body or kind != "none" or method in ("POST", "PUT", "PATCH"):
            fwd.append(("Content-Length", str(len(out_body))))
        sent.update(placeholders)
        model_call = method == "POST" and path in MODEL_PATHS
        self.stats.record_request(model_call, placeholders)
        entry.update(model_call=model_call, masked=len(placeholders),
                     placeholders=sorted(set(placeholders), key=_placeholder_key), req_bytes=len(out_body))
        self._save_body(rid, ".req.json" if is_json else ".req", out_body)

        try:
            rstart, rheaders = up.request(_head_bytes(f"{method} {target} HTTP/1.1", fwd) + out_body,
                                          idempotent=method in ("GET", "HEAD", "OPTIONS"))
            status = _status_code(rstart)
        except (OSError, ConnectionError, _BadRequest) as e:
            self.stats.record_upstream_error()
            done(status=502, error=f"upstream: {type(e).__name__}: {e}"[:300])
            self._respond(csock, 502, {"error": {"type": "mpg_upstream_error",
                                                 "message": f"Co-Co Mellum Live: upstream {host} failed"}}, keep)
            return keep

        if is_ws and status == 101:
            self.stats.record_ws()
            done(status=101)
            hdrs = [(k, v) for k, v in rheaders if k.lower() != "sec-websocket-extensions"]
            try:
                csock.sendall(_head_bytes(rstart, hdrs))
            except OSError:
                return False
            self._websocket(csock, creader, up, host, path, sent, vault)
            return False

        try:
            resp_bytes = self._relay_response(csock, up, method, status, rstart, rheaders, version, rid, sent,
                                              vault)
        except _ClientGone:
            up.close()
            done(status=status, error="client went away")
            return False
        except (OSError, ConnectionError, _BadRequest) as e:
            # Upstream died mid-answer; the client's response is already half sent, so close it too.
            self.stats.record_upstream_error()
            up.close()
            done(status=status, error=f"upstream mid-response: {type(e).__name__}: {e}"[:300])
            return False
        except Exception as e:  # noqa: BLE001 - a bug (e.g. in the restorer): log the request, drop the connection
            up.close()
            done(status=status, error=f"gateway error mid-response: {type(e).__name__}: {e}"[:300])
            return False
        done(status=status, resp_bytes=resp_bytes)
        return keep

    def _relay_response(self, csock, up: _Upstream, method: str, status: int, rstart: str, rheaders,
                        client_version: str, rid: str, sent: set[str], vault) -> int:
        """Send the upstream answer to the client: SSE restored live, JSON restored whole, anything else
        passed through. Returns the number of upstream body bytes."""
        no_body = method == "HEAD" or status in (204, 304) or 100 <= status < 200
        kind, length = ("none", 0) if no_body else _framing(rheaders, request=False)
        up_keep = (kind != "close" and "close" not in _htokens(rheaders, "connection")
                   and rstart.startswith("HTTP/1.1"))
        mime = _mime(rheaders)
        enc = (_hget(rheaders, "content-encoding") or "").strip().lower()
        base = _drop_hop(rheaders, ("content-length",))
        chunked_ok = client_version == "HTTP/1.1"
        status_line = "HTTP/1.1 " + rstart.split(None, 1)[1]
        reader = up.reader

        def send(data: bytes) -> None:
            try:
                csock.sendall(data)
            except OSError as e:
                raise _ClientGone() from e

        def send_chunk(data: bytes) -> None:
            if data:  # an empty chunk would end the body
                send(b"%x\r\n%s\r\n" % (len(data), data) if chunked_ok else data)

        def stream_head(hdrs) -> None:
            send(_head_bytes(status_line, hdrs + ([("Transfer-Encoding", "chunked")] if chunked_ok
                                                  else [("Connection", "close")])))

        total = 0
        if no_body:
            cl = _hget(rheaders, "content-length")
            send(_head_bytes(status_line, base + ([("Content-Length", cl)] if cl is not None else [])))
        elif mime == "text/event-stream" and enc in ("", "identity"):
            stream_head(base)
            restorer, parser, last_name = self._restorer(vault, sent, rid), SSEParser(), None
            raw = bytearray()
            for piece in _iter_body(reader, kind, length):
                total += len(piece)
                if len(raw) < MAX_LOGGED_RESP:
                    raw += piece
                out = []
                for ev in parser.feed(piece):
                    if ev.data is not None:
                        last_name = ev.name
                    out.append(restore_sse_event(restorer, ev))
                send_chunk(b"".join(out))  # one write per upstream read: streaming stays live
            tail = [restore_sse_event(restorer, ev) for ev in parser.close()]
            tail.append(restore_sse_close(restorer, last_name))
            send_chunk(b"".join(tail))
            self._save_body(rid, ".resp", bytes(raw))  # before the last chunk: the log is complete when the client is done
            if chunked_ok:
                send(b"0\r\n\r\n")
        elif _is_json_mime(mime):
            body = _read_body(reader, kind, length)
            total = len(body)
            self._save_body(rid, ".resp", body)
            hdrs = base
            if enc not in ("", "identity"):
                try:
                    body = decompress(body, enc)
                    hdrs = [(k, v) for k, v in hdrs if k.lower() != "content-encoding"]
                except ValueError:
                    self._log(kind="warn", id=rid, note=f"undecodable {enc} JSON answer passed through")
            # Always parse: no byte-level shortcut, the upstream escapes "<" as \\u003c (Go-style JSON).
            if body.strip() and "content-encoding" not in {k.lower() for k, _ in hdrs}:
                try:
                    obj = json.loads(body.decode("utf-8"))
                except ValueError:
                    self._log(kind="warn", id=rid, note="unparsable JSON answer passed through")
                else:
                    restored = self._restorer(vault, sent, rid).restore_obj(obj)
                    if restored != obj:
                        body = _dump_json(restored)
            send(_head_bytes(status_line, hdrs + [("Content-Length", str(len(body)))]) + body)
        else:
            if enc not in ("", "identity") and mime == "text/event-stream":
                self._log(kind="warn", id=rid, note=f"{enc}-encoded stream passed through unrestored")
            raw = bytearray()
            if kind == "length":
                send(_head_bytes(status_line, base + [("Content-Length", str(length))]))
                for piece in _iter_body(reader, kind, length):
                    total += len(piece)
                    if len(raw) < MAX_LOGGED_RESP:
                        raw += piece
                    send(piece)
                self._save_body(rid, ".resp", bytes(raw))
            else:
                stream_head(base)
                for piece in _iter_body(reader, kind, length):
                    total += len(piece)
                    if len(raw) < MAX_LOGGED_RESP:
                        raw += piece
                    send_chunk(piece)
                self._save_body(rid, ".resp", bytes(raw))
                if chunked_ok:
                    send(b"0\r\n\r\n")
        if not up_keep:
            up.close()
        return total

    # --- WebSocket relay -------------------------------------------------------------------------------

    def _websocket(self, csock, creader: _Reader, up: _Upstream, host: str, path: str, sent: set[str],
                   vault) -> None:
        """Relay frames both ways in one thread (an SSL object must not be read and written from two
        threads at once). Client → model text: masked. Model → client text: restored, only placeholders
        that went up on this connection (sent)."""
        usock, ureader = up.sock, up.reader
        restorer = self._restorer(vault, sent, None)
        sides = {"c": (csock, creader), "u": (usock, ureader)}
        frags: dict[str, list | None] = {"c": None, "u": None}  # [opcode, [payloads], size]
        got_close = {"c": False, "u": False}
        answer = {"id": None, "bytes": 0}  # body-log id of the latest client message and its .resp size

        def to_client(op: int, payload: bytes) -> None:
            csock.sendall(_ws_encode(op, payload, mask=False))

        def to_upstream(op: int, payload: bytes) -> None:
            usock.sendall(_ws_encode(op, payload, mask=True))

        def fail(code: int, reason: str) -> None:
            self._log(kind="ws", host=host, path=path, status=code, error=reason)
            for fn in (to_client, to_upstream):
                with contextlib.suppress(OSError):
                    fn(8, _close_payload(code, reason))

        def from_client(op: int, msg: bytes) -> None:
            if op != 1:
                self.stats.record_failed_closed()
                raise _WSClose(1008, "binary messages are not forwarded to the model")
            try:
                obj = json.loads(msg.decode("utf-8"))
            except ValueError:
                self.stats.record_failed_closed()
                raise _WSClose(1008, "only JSON messages are forwarded to the model") from None
            model_call = isinstance(obj, dict) and obj.get("type") == "response.create"
            try:
                if model_call:
                    self._wait_scans()
                masked, phs = vault.mask_json(obj)
                data = _dump_json(masked)
            except Exception as e:  # noqa: BLE001 - fail closed
                self.stats.record_failed_closed()
                raise _WSClose(1008, f"message could not be masked ({type(e).__name__})") from e
            rid = self._new_id()
            answer.update(id=rid, bytes=0)
            sent.update(phs)
            self.stats.record_request(model_call, phs)
            self._log(kind="ws", id=rid, host=host, method="WS", path=path, model_call=model_call,
                      masked=len(phs), placeholders=sorted(set(phs), key=_placeholder_key), req_bytes=len(data))
            self._save_body(rid, ".req.json", data)
            to_upstream(1, data)

        def save_answer(msg: bytes) -> None:
            # Appended to the .resp of the latest client message, as SSE "data:" lines (model_view parses
            # those). Raw, before the restore: placeholders only.
            if answer["id"] is None or answer["bytes"] >= MAX_LOGGED_RESP:
                return
            block = b"".join(b"data: " + line + b"\n" for line in msg.split(b"\n")) + b"\n"
            answer["bytes"] += len(block)
            self._append_body(answer["id"], ".resp", block)

        def from_upstream(op: int, msg: bytes) -> None:
            if op == 2:
                to_client(2, msg)
                return
            save_answer(msg)
            try:
                text = msg.decode("utf-8")
            except UnicodeDecodeError:
                to_client(1, msg)
                return
            try:
                obj = json.loads(text)
            except ValueError:  # not JSON: plain text restore
                to_client(1, vault.restore_text(text, allowed=sent).encode("utf-8", errors="surrogatepass"))
                return
            if isinstance(obj, dict):
                for o in restorer.on_event(obj):
                    to_client(1, _dump_json(o))
            else:  # JSON but not an object: restore the parsed value (sees \\u003c, inserts values escaped)
                restored = restorer.restore_obj(obj)
                to_client(1, msg if restored == obj else _dump_json(restored))

        def flush_restorer() -> None:
            for o in restorer.finish():
                to_client(1, _dump_json(o))

        try:
            while True:
                ready = [s for s, (sock, r) in sides.items() if r.pending()]
                if not ready:
                    socks = {sock: s for s, (sock, _r) in sides.items()}
                    r, _, _ = select.select(list(socks), [], [], IDLE_TIMEOUT)
                    if not r:
                        fail(1001, "idle timeout")
                        return
                    ready = [socks[x] for x in r]
                for side in ready:
                    frame = _ws_read(sides[side][1])
                    if frame is None:
                        if side == "u":
                            with contextlib.suppress(OSError):
                                flush_restorer()
                        return  # one side hung up: the caller closes both
                    fin, rsv, op, payload = frame
                    if rsv:
                        raise _WSClose(1008, "RSV bits set without a negotiated extension")
                    if op >= 8:  # control frames: never fragmented, passed straight through
                        if op == 8:
                            if side == "u":
                                flush_restorer()
                            got_close[side] = True
                            (to_client if side == "u" else to_upstream)(8, payload)
                            if got_close["c"] and got_close["u"]:
                                return
                        elif op in (9, 10):
                            (to_client if side == "u" else to_upstream)(op, payload)
                        else:
                            raise _WSClose(1008, f"unknown control opcode {op}")
                        continue
                    if op == 0:
                        if frags[side] is None:
                            raise _WSClose(1008, "continuation frame without a message")
                        frags[side][1].append(payload)
                        frags[side][2] += len(payload)
                    elif op in (1, 2):
                        if frags[side] is not None:
                            raise _WSClose(1008, "new message inside a fragmented one")
                        frags[side] = [op, [payload], len(payload)]
                    else:
                        raise _WSClose(1008, f"unknown opcode {op}")
                    if frags[side][2] > MAX_WS_MESSAGE:
                        raise _WSClose(1009, "message too large")
                    if not fin:
                        continue
                    mop, parts, _n = frags[side]
                    frags[side] = None
                    (from_client if side == "c" else from_upstream)(mop, b"".join(parts))
        except _WSClose as e:
            fail(e.code, e.reason)
        except (OSError, ConnectionError):
            pass
        finally:
            self._log(kind="ws", host=host, path=path, note="closed")


def _count_items(body: bytes, headers) -> int:
    """Telemetry items in a (gzip) NDJSON or JSON array body. Only counted, never forwarded."""
    try:
        text = decompress(body, _hget(headers, "content-encoding", "")).decode("utf-8", errors="replace")
    except ValueError:
        return 0
    s = text.strip()
    if s.startswith("["):
        try:
            v = json.loads(s)
            return len(v) if isinstance(v, list) else 1
        except ValueError:
            pass
    return sum(1 for line in text.splitlines() if line.strip())
