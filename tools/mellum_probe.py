"""Send ONE tiny request to Mellum2 and print your key's limits (x-ratelimit-* headers), latency and token usage.

    set -a; source .env; set +a
    python3 tools/mellum_probe.py

Use the output to set MELLUM_THREADS (parallel requests) and to estimate how many questions fit in a repo's
time budget. The key itself is never printed.
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request

URL = os.environ.get("MELLUM_URL", "https://tum-hackathon-api.labs.jb.gg").rstrip("/") + "/v1/chat/completions"
MODEL = os.environ.get("MELLUM_MODEL", "JetBrains/Mellum2.1-12B-A2.5B-Thinking")


def main():
    key = os.environ.get("MELLUM_KEY", "").strip()
    if not key:
        sys.exit("MELLUM_KEY is not set (run: set -a; source .env; set +a)")
    body = json.dumps({"model": MODEL, "temperature": 0, "max_tokens": 600,
                       "messages": [{"role": "user", "content": "Answer with exactly one word: OK"}]}).encode()
    req = urllib.request.Request(URL, body, {"Content-Type": "application/json", "Authorization": f"Bearer {key}"})
    t = time.time()
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            headers, data, status = dict(r.headers), json.loads(r.read()), r.status
    except urllib.error.HTTPError as e:
        headers, data, status = dict(e.headers or {}), {"error": e.read()[:300].decode(errors="replace")}, e.code
    print(f"HTTP {status} in {time.time() - t:.1f}s")
    for k, v in sorted(headers.items()):
        if k.lower().startswith("x-ratelimit") or k.lower() == "retry-after":
            print(f"  {k}: {v}")
    if "usage" in data:
        print("usage:", data["usage"])
        msg = (data.get("choices") or [{}])[0].get("message") or {}
        print("answer:", repr((msg.get("content") or "")[:80]))
    else:
        print(data)


if __name__ == "__main__":
    main()
