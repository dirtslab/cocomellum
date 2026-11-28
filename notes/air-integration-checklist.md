# JetBrains Air integration checklist

Goal: ship the gateway as an **ACP proxy agent** for the +10% bonus. Air talks to the gateway as if it were a
normal agent. The gateway forwards everything to a real coding agent that only ever works on a sanitized shadow
copy of the repo, and restores real values in everything that comes back.

```text
JetBrains Air  ──ACP / stdio──▶  gateway-acp  ──ACP / stdio──▶  real agent (e.g. opencode acp)
   real repo                    mapping.json                     shadow copy (<SECRET_N> only)
```

## Setup

Register the gateway in `~/.jetbrains/acp.json` (merge with existing entries, then restart the IDE):

```json
{
  "agent_servers": {
    "Mellum Gateway → OpenCode": {
      "command": "/home/dirt/Documents/code/hackatum/cocomellum/bin/gateway-acp",
      "args": ["--downstream", "opencode", "acp"],
      "env": { "MELLUM_URL": "...", "MELLUM_KEY": "..." }
    }
  }
}
```

> **Rule:** stdout carries ACP messages only. Every log line goes to stderr or a log file, or the stream breaks.

## Overview

| Step | Task | Time | Priority |
|------|------|------|----------|
| 0 | Pick downstream agent | ~10 min | Must |
| 1 | Transparent logging proxy | ~1 h | **Must — do first** |
| 2 | Shadow workspace on `session/new` | ~1–1.5 h | Must |
| 3 | Restore on the way back | ~1 h | Must |
| 4 | Sanitize user input | ~30 min | Robustness |
| 5 | Sync edits back to the real repo | ~1–1.5 h | Must |
| 6 | Mellum within rate limits | ~1 h | Robustness |
| 7 | Terminal and edge cases | if time | Robustness |
| 8 | Demo prep | ~1 h | Must — don't skip |

**Minimum viable bonus:** steps 0–3 and 5.

---

## 0. Pick the downstream agent · ~10 min

- [ ] Add the agent directly to `acp.json` and confirm it works in Air **without** the gateway.

## 1. Transparent logging proxy · ~1 h

The most important step: it removes the integration risk before any privacy logic exists.

- [ ] `gateway/acp_proxy.py`: spawn the downstream agent, relay JSON lines both ways (two async readers).
- [ ] Log every message with its direction (`AIR→AGENT`, `AGENT→AIR`).
- [ ] `bin/gateway-acp` launcher and `acp.json` entry.
- [ ] Read the log and use it as the spec: does the agent use `fs/read_text_file`? `terminal/*`? What do
      `session/update` messages look like?

**Done when:** a full chat turn works through the proxy and the traffic log is captured.

## 2. Shadow workspace on `session/new` · ~1–1.5 h

- [ ] Take `cwd`, copy the repo to `~/.cache/mpg/<hash>/` and sanitize the copy.
- [ ] Keep `mapping.json` **outside** the shadow dir.
- [ ] Rewrite `cwd` to the shadow path before forwarding.
- [ ] Use regex/entropy only at first (no Mellum) to iterate quickly.

**Done when:** asking the agent to print `.env` shows `<SECRET_N>`.

## 3. Restore on the way back · ~1 h

- [ ] Recursive string walker that applies `restore()` to every `AGENT→AIR` string
      (skip `id`, `method`, `jsonrpc`).
- [ ] Rewrite shadow paths to real paths.

**Done when:** Air's chat shows real values while the agent log shows only placeholders.
📸 Screenshot this for the demo.

## 4. Sanitize user input · ~30 min

- [ ] Sanitize `session/prompt` text and attached resources (mapping lookup + regex).
- [ ] Sanitize the content Air returns for `fs/read_text_file`.

**Done when:** a secret pasted into the prompt never reaches the agent in plain text.

## 5. Sync edits back to the real repo · ~1–1.5 h

- [ ] At turn end (`stopReason`): hash-diff the shadow dir against the snapshot, restore changed and new files,
      write them to the real paths, mirror deletions.
- [ ] If the agent uses `fs/write_text_file`: restore the content and rewrite the path.
- [ ] Safety check: unknown or missing placeholders → warn, don't write broken content.

**Done when:** the agent edits a config file containing a secret, and the real file has the edit plus the
original secret.

## 6. Mellum within rate limits · ~1 h

- [ ] Run the full pipeline (heuristics → Mellum) once at `session/new`; cache verdicts by value hash.
- [ ] Mid-session, send only unseen candidates to Mellum; fail closed (mask) when there's no verdict.
- [ ] Re-sanitize only files whose hash changed.
- [ ] Show progress, e.g. `Gateway: scanned 142 files, masked 17 values`.

## 7. Terminal and edge cases · if time

- [ ] Force `terminal/*` commands to use the shadow `cwd`, and sanitize their output.
- [ ] Handle cancel mid-turn, a downstream crash, and multiple sessions (one shadow dir each).

## 8. Demo prep · ~1 h

- [ ] Demo repo with a `.env`, an internal host in YAML, an IBAN in a fixture, and a decoy
      (`pk_live` key or a hash).
- [ ] Script: ask for a refactor → real diff in Air → agent-side log full of placeholders.
- [ ] README section with the `acp.json` snippet.
