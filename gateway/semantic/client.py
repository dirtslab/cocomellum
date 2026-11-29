"""Mellum2 client (OpenAI-compatible /v1/chat/completions on the hackathon LiteLLM proxy).

* key from MELLUM_KEY, URL from MELLUM_URL (default the hackathon endpoint), model from MELLUM_MODEL
* the key is never printed or logged
* urllib honours HTTPS_PROXY by itself (needed in scoring)
* pacing: a shared RateLimiter keeps requests and tokens of the last 60 s under the key's per-minute limits
  (read from the x-ratelimit-*-limit-* headers; defaults MELLUM_RPM=10, MELLUM_TPM=50000) and waits BEFORE
  sending, so we do not burn requests on 429s
* HTTP 429 -> one shared cooldown for all threads (Retry-After), then retry
* a global deadline stops everything: if waiting for the rate window would pass it, give up immediately
* empty answer (thinking used up max_tokens) -> retry with a larger max_tokens
* returns None when Mellum2 gave no usable answer: the caller must then MASK (fail closed)
"""
from __future__ import annotations

import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import deque

from .cache import AnswerCache

DEFAULT_URL = "https://tum-hackathon-api.labs.jb.gg"
DEFAULT_MODEL = "JetBrains/Mellum2.1-12B-A2.5B-Thinking"


class RateLimiter:
    """Sliding 60 s window over requests and (estimated) tokens, shared by all threads of one client."""

    def __init__(self, rpm: int, tpm: int, window: float = 60.0, margin: float = 0.9):
        self.rpm, self.tpm, self.window, self.margin = rpm, tpm, window, margin
        self.events: deque = deque()          # (time, tokens)
        self.cooldown_until = 0.0
        self.lock = threading.Lock()

    def update_limits(self, headers: dict):
        """Take the tightest per-minute limits the server announces (api_key / team_member / team)."""
        req = [int(v) for k, v in headers.items() if re.search(r"limit-requests$", k) and str(v).isdigit()]
        tok = [int(v) for k, v in headers.items() if re.search(r"limit-tokens$", k) and str(v).isdigit()]
        with self.lock:
            if req:
                self.rpm = min(req)
            if tok:
                self.tpm = min(tok)

    def acquire(self, tokens: int, deadline: float) -> bool:
        """Block until a request with ~tokens fits the window. False if that would pass the deadline."""
        while True:
            with self.lock:
                now = time.monotonic()
                while self.events and now - self.events[0][0] >= self.window:
                    self.events.popleft()
                used = sum(t for _, t in self.events)
                max_req = max(1, self.rpm - 1)
                max_tok = self.tpm * self.margin
                if now < self.cooldown_until:
                    wait = self.cooldown_until - now
                elif len(self.events) < max_req and (used + tokens <= max_tok or not self.events):
                    self.events.append((now, tokens))
                    return True
                else:
                    wait = self.window - (now - self.events[0][0]) + 0.2
            if time.monotonic() + wait > deadline - 5:
                return False
            time.sleep(min(wait, 5.0))

    def settle(self, estimated: int, actual: int):
        """Replace the estimate of the newest matching event by the real token count from 'usage'."""
        if actual <= 0:
            return
        with self.lock:
            for i in range(len(self.events) - 1, -1, -1):
                t, tok = self.events[i]
                if tok == estimated:
                    self.events[i] = (t, actual)
                    return

    def penalize(self, seconds: float):
        with self.lock:
            self.cooldown_until = max(self.cooldown_until, time.monotonic() + seconds)


class MellumClient:
    def __init__(self, url: str, key: str, model: str, deadline: float, cache: AnswerCache | None = None):
        self.endpoint = url.rstrip("/") + "/v1/chat/completions"
        self._key = key
        self.model = model
        self.deadline = deadline
        self.cache = cache or AnswerCache(None)
        self.lock = threading.Lock()
        self.stats = {"requests": 0, "ok": 0, "failed": 0, "cache_hits": 0, "retries_429": 0,
                      "prompt_tokens": 0, "completion_tokens": 0, "waited_for_rate_s": 0.0}
        self.limits: dict[str, str] = {}      # last x-ratelimit-* headers seen
        self.rate = RateLimiter(int(os.environ.get("MELLUM_RPM", 10)), int(os.environ.get("MELLUM_TPM", 50000)))

    replay = False      # MELLUM_REPLAY=1: answer only from MELLUM_CACHE, never call the network (free dev analysis)

    @classmethod
    def from_env(cls, deadline: float) -> "MellumClient | None":
        key = os.environ.get("MELLUM_KEY", "").strip()
        replay = os.environ.get("MELLUM_REPLAY", "") not in ("", "0")
        if not key and not replay:
            return None
        client = cls(os.environ.get("MELLUM_URL", DEFAULT_URL), key,
                     os.environ.get("MELLUM_MODEL", DEFAULT_MODEL), deadline, AnswerCache.from_env())
        client.replay = replay
        return client

    def left(self) -> float:
        return self.deadline - time.monotonic()

    def _count(self, **kw):
        with self.lock:
            for k, v in kw.items():
                self.stats[k] = self.stats.get(k, 0) + v

    @staticmethod
    def estimate_tokens(prompt: str, max_tokens: int) -> int:
        """Prompt (~3.5 chars per token) plus the expected answer (thinking usually uses ~half of max_tokens)."""
        return len(prompt) // 3 + max_tokens // 2

    def chat(self, prompt: str, max_tokens: int = 4000) -> str | None:
        cached = self.cache.get(self.model, prompt)
        if cached is not None:
            self._count(cache_hits=1)
            return cached
        if self.replay:
            self._count(replay_misses=1)             # not in the cache: same as no answer -> masked
            return None
        retries = int(os.environ.get("MELLUM_RETRIES", 6))
        for attempt in range(retries):
            est = self.estimate_tokens(prompt, max_tokens)
            t_wait = time.monotonic()
            if not self.rate.acquire(est, self.deadline):
                return None                              # the rate window would not open before the deadline
            self._count(waited_for_rate_s=round(time.monotonic() - t_wait, 1))
            if self.left() < 5:
                return None
            body = json.dumps({"model": self.model, "temperature": 0, "max_tokens": max_tokens,
                               "messages": [{"role": "user", "content": prompt}]}).encode()
            req = urllib.request.Request(self.endpoint, body, {"Content-Type": "application/json",
                                                               "Authorization": f"Bearer {self._key}"})
            self._count(requests=1)
            try:
                with urllib.request.urlopen(req, timeout=max(5.0, min(180.0, self.left()))) as resp:
                    self._remember_limits(resp.headers)
                    data = json.loads(resp.read())
                usage = data.get("usage") or {}
                p_tok, c_tok = int(usage.get("prompt_tokens") or 0), int(usage.get("completion_tokens") or 0)
                self._count(prompt_tokens=p_tok, completion_tokens=c_tok)
                self.rate.settle(est, p_tok + c_tok)
                content = ((data.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
                if content.strip():
                    self._count(ok=1)
                    self.cache.put(self.model, prompt, content)
                    return content
                max_tokens = min(16000, max_tokens * 2)     # thinking ate the budget: ask again with more room
            except urllib.error.HTTPError as e:
                self._remember_limits(e.headers or {})
                if e.code == 429:
                    self._count(retries_429=1)
                    retry_after = float((e.headers or {}).get("retry-after") or 10)
                    self.rate.penalize(max(retry_after, 5.0))   # every thread pauses, not just this one
                elif e.code in (401, 403):
                    print(f"mellum: HTTP {e.code} (check MELLUM_KEY); masking instead", file=sys.stderr)
                    self._count(failed=1)
                    return None
                else:
                    self.rate.penalize(2 + 3 * attempt)
            except Exception:  # noqa: BLE001  timeouts, connection resets
                self.rate.penalize(2 + 3 * attempt)
        self._count(failed=1)
        return None

    def _remember_limits(self, headers):
        try:
            items = list(headers.items())
        except AttributeError:
            return
        found = {k.lower(): v for k, v in items if k.lower().startswith("x-ratelimit")}
        if found:
            with self.lock:
                self.limits.update(found)
            self.rate.update_limits(found)
