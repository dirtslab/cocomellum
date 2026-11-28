# JetBrains Air integration checklist

Goal: ship the gateway as an **ACP proxy agent** named **Co-Co Mellum** for the +10% bonus. Air talks to the
gateway as if it were a normal agent. The gateway forwards everything to a real coding agent (GitHub Copilot
CLI) that only ever works on a sanitized shadow copy of the repo, and restores real values in everything that
comes back.

```text
JetBrains Air  ──ACP / stdio──▶  Co-Co Mellum   ──ACP / stdio──▶  Copilot CLI (copilot --acp --stdio)
   real repo                    (gateway-acp)                     shadow copy (<SECRET_N> only)
                                mapping.json
```

## Setup

Downstream is the Copilot CLI binary that Air's registry agent "GitHub Copilot" already installed. Give it a
stable path (update the link when Air upgrades the agent):

```bash
mkdir -p ~/.local/bin
ln -sf ~/.cache/JetBrains/IntelliJIdea2026.3/acp-agents/github-copilot/1.575.0/node_modules/@github/copilot-linux-x64/copilot ~/.local/bin/copilot-acp
```

Register the gateway in `~/.jetbrains/acp.json`: copy [`air/acp.json`](../air/acp.json) there, or merge its
entry into an existing file, then restart the IDE. Adjust the two absolute paths to your checkout and home dir.

```json
{
  "agent_servers": {
    "Co-Co Mellum": {
      "command": "/home/dirt/Documents/code/hackatum/cocomellum/bin/gateway-acp",
      "args": ["--downstream", "/home/dirt/.local/bin/copilot-acp", "--acp", "--stdio"]
    }
  }
}
```

Never put `MELLUM_KEY` into the committed file. If the gateway needs it, add an `"env"` block only in your
local `~/.jetbrains/acp.json`.

> **Rule:** stdout carries ACP messages only. Every log line goes to stderr or a log file, or the stream breaks.

Traffic logs: `~/.cache/mpg/logs/acp-*.jsonl` (mode 0600, they hold real unsanitized traffic). Summary of the
newest one: `python3 gateway/acp_log_summary.py`.

Code: `gateway/acp_proxy.py` (transport, `--transparent` = step 1 behaviour), `gateway/acp_gateway.py` (privacy
rules), `gateway/shadow.py` (shadow copy). Test without the IDE:

```bash
python3 gateway/acp_smoke.py --cwd REPO --prompt "Run exactly this shell command: cat .env" \
  -- bin/gateway-acp --downstream ~/.local/bin/copilot-acp --acp --stdio
```

Env vars: `MPG_CACHE` (default `~/.cache/mpg`), `MPG_DETECTOR` (a `starter/detectors.py` key, default `regex`),
`MPG_PERMIT_ALLOW_ALL=1` (lift the allow-all block), `MPG_ACP_LOG` (log path).

## Overview

| Step | Task | Time | Priority |
|------|------|------|----------|
| 0 | Pick downstream agent | ~10 min | ✅ done (Copilot CLI) |
| 1 | Transparent logging proxy | ~1 h | ✅ done |
| 2 | Shadow workspace + seal off the real repo | ~1.5–2 h | ✅ done (Air check pending) |
| 3 | Restore on the way back (streaming-safe) | ~1–1.5 h | Must |
| 4 | Sanitize user input | ~30 min | Robustness |
| 5 | Sync edits back to the real repo | ~1–1.5 h | Must |
| 6 | Mellum within rate limits | ~1 h | Robustness |
| 7 | Session lifecycle and edge cases | if time | Robustness |
| 8 | Demo prep | ~1 h | Must — don't skip |

**Minimum viable bonus:** steps 0–3 and 5.

---

## 0. Pick the downstream agent · ✅

- [x] Copilot works in Air directly (registry agent "GitHub Copilot", no gateway).
- [x] Downstream command: `~/.local/bin/copilot-acp --acp --stdio` (see Setup). Answers `initialize` and
      `session/new` immediately; stdout is clean JSON.

Don't use `npx @github/copilot-language-server --acp` (what Air itself runs): started outside Air it printed
nothing for more than 2 minutes.

## 1. Transparent logging proxy · ✅

- [x] `gateway/acp_proxy.py`: spawn the downstream agent, relay JSON lines both ways, `handle()` hook for
      later steps.
- [x] Log every message with its direction (`AIR→AGENT`, `AGENT→AIR`) to JSONL; `gateway/acp_log_summary.py`.
- [x] `bin/gateway-acp` launcher and `acp.json` entry.
- [x] Full chat turn in Air through the proxy, traffic log captured.

### Findings (Copilot CLI 1.0.105, Air in IntelliJ 2026.3, 2026-11-28)

One turn ("change the createError error text") produced: `initialize`, `session/list` ×8, `session/new` ×2,
`session/close`, `session/prompt`, `session/set_config_option`, one `session/request_permission`, and 518
`session/update` (402 `agent_thought_chunk`, 72 `agent_message_chunk`, 12 `tool_call`, 15 `tool_call_update`,
10 `usage_update`, plus `available_commands_update`, `config_option_update`, `session_info_update`).

1. **Copilot does all file and shell access itself.** Zero `fs/*` and zero `terminal/*` calls. It searched,
   viewed, ran `pwd && rg …` and edited with `apply_patch` using its own tools. The shadow copy is the only
   protection, and the end-of-turn hash diff is the only way edits come back.
2. **Air gives Copilot a direct line to the IDE.** `session/new` carries
   `mcpServers: [{name: "jetbrains_air_ide", command: ".../idea", args: ["stdioMcpServer", …]}]`. Copilot talks
   to it directly, not through the proxy, and its tools read the **real** project. Must be stripped.
3. **The real repo path must never reach the agent.** Air sends it in `cwd` (`session/new`, `session/list`,
   `session/load`) and possibly prompt text; `_meta.additionalRoots` carries extra JetBrains paths. Copilot
   reads paths outside its `cwd` after a permission prompt ("Access paths outside trusted directories"), and
   with `allow_all` on (`session/set_config_option configId=allow_all value=on`, one click in Air) it doesn't
   ask at all.
4. **Placeholders will be split across chunks.** `agent_message_chunk` texts are 1–15 characters, so
   `<SECRET_1>` arrives as e.g. `<SEC` + `RET_1>`. Same for `agent_thought_chunk`, which Air also shows.
5. **Paths and content in tool traffic:** `tool_call.locations[].path`, `rawInput.path`, `rawInput.command`,
   `rawInput` as a raw `apply_patch` string, `content[]` of type `diff` (`path`, `oldText`, `newText`), shell
   output in `content[].content.text`, and git diffs in `rawOutput.detailedContent` that write paths as
   `a/home/dirt/...` (no leading slash).
6. **Session lifecycle:** Air calls `session/list` (with `cwd`, result has `sessions[].cwd`), `session/close`
   and `session/set_config_option`; Copilot advertises `loadSession: true`. Permission requests and Air's
   answers (`{"outcome": {"outcome": "selected", "optionId": "allow_once"}}`) relay fine.

## 2. Shadow workspace + seal off the real repo · ✅

- [x] On `session/new` and `session/load`: copy the repo to `~/.cache/mpg/shadow/<name>-<hash>/` and sanitize
      the copy (`gateway/shadow.py`, same rules as the starter's `sanitize`). Mapping in
      `~/.cache/mpg/maps/<name>-<hash>.json` (0600), outside the shadow dir, reused on rebuild so placeholder
      numbers stay stable. Not copied: `.git` (history can't be sanitized), `node_modules`, venvs, caches,
      `.idea`, symlinks, files > 5 MB. Built once per repo per gateway process.
- [x] Real path → shadow path in **every** `AIR→AGENT` string, both the path Air sends and its realpath, whole
      path components only (`/repo` doesn't match `/repo2`). `sessionId → workspace` table kept.
- [x] All `mcpServers` dropped from `session/new` and `session/load` (Air only sends `jetbrains_air_ide`).
- [x] Permission requests with paths outside the shadow dir (and outside Air's `additionalRoots` skill dirs) are
      answered `reject_once` by the gateway and never reach Air; Air gets a "Co-Co Mellum: blocked …" line.
- [x] `allow_all` decided: **blocked**. `session/set_config_option allow_all=on` and the `/allow-all`, `/yolo`,
      `/permissions` commands get an error, and those commands are removed from Air's command list.
      `MPG_PERMIT_ALLOW_ALL=1` lifts it.
- [x] Detector: `starter/detectors.py` `regex` by default (no Mellum yet).
- [x] Failing to build the shadow (missing `cwd`, `cwd` containing the cache) returns an error to Air; the real
      `cwd` is never forwarded as a fallback.
- [x] The downstream agent gets the gateway's environment minus `MELLUM_*`, `MPG_*`, `GATEWAY_*`: Copilot runs
      `env` unprompted, so it would otherwise see `MELLUM_KEY` once it is set in `acp.json`.
- [x] Check in Air: shadow built, `cwd` rewritten, `jetbrains_air_ide` dropped, and
      `cat conf/5fb5a784.env` (bench repo `02dfa7ec`) shows `<SECRET_N>` in Air's tool card (2026-11-28).

**Done when:** asking the agent to print `.env` shows `<SECRET_N>`, its `pwd` shows the shadow path, and no
`jetbrains_air_ide` tools are available to it. ✅ All three verified live with Copilot CLI 1.0.117; no real
secret appeared anywhere in the traffic log.

### Findings from step 2

- **Copilot checks paths inside shell commands too**: `cat /etc/hostname` triggers the same "Access paths outside
  trusted directories" request as its file viewer, so the gateway's reject covers both.
- **A rejected tool call ends Copilot's turn** ("Operation cancelled by user", `stopReason: end_turn`), even if the
  prompt had more steps. Keep demo prompts to one thing per turn.
- **Copilot runs `env` on its own** when asked about ".env" files; the process environment is a leak channel
  (handled by scrubbing, see above). Air's environment also gives it `SSH_AUTH_SOCK` and `GIT_ASKPASS`.
- **Copilot refuses to print `.env` "verbatim"** in its answer (safety). Use a shell command (`cat .env`) or an edit
  task in the demo; the tool output shows exactly what the agent saw.
- **Copilot's built-in GitHub MCP server stays** (remote GitHub API, not the local disk). `--disable-builtin-mcps`
  on the downstream command would remove it too.
- **Until steps 3 and 5 exist**, Air shows placeholders and shadow paths, and edits stay in the shadow copy:
  they do not reach the real repo yet.

## 3. Restore on the way back · ~1–1.5 h

- [ ] Recursive string walker that applies `restore()` to every `AGENT→AIR` string
      (skip `id`, `method`, `jsonrpc`, `sessionId`, `toolCallId`).
- [ ] Streaming-safe restore for `agent_message_chunk` and `agent_thought_chunk`: per session, hold back a
      trailing partial `<…` that could still become a placeholder, prepend it to the next chunk, flush it at
      turn end (finding 4).
- [ ] Rewrite shadow paths to real paths as a plain substring, also the form **without** the leading `/`
      (git diffs `a/home/...`). Covers all fields in finding 5, `sessions[].cwd` in the `session/list` result,
      and permission requests shown to Air.

**Done when:** Air's chat, tool cards and diffs show real values and real paths while the agent log shows only
placeholders and shadow paths.
📸 Screenshot this for the demo.

## 4. Sanitize user input · ~30 min

- [ ] Sanitize `session/prompt` text and any attached resources (mapping lookup + regex). The test turn had
      text only; check what Air sends when a file or selection is attached.
- ~~Sanitize the content Air returns for `fs/read_text_file`~~: Copilot never calls it (finding 1).

**Done when:** a secret pasted into the prompt never reaches the agent in plain text.

## 5. Sync edits back to the real repo · ~1–1.5 h

- [ ] At turn end (`session/prompt` result with `stopReason`): hash-diff the shadow dir against the snapshot,
      restore changed and new files, write them to the real paths, mirror deletions. This is the only route:
      Copilot edits on disk with `apply_patch` and never calls `fs/write_text_file` (finding 1).
- [ ] Safety check: unknown or missing placeholders → warn, don't write broken content.

**Done when:** the agent edits a config file containing a secret, and the real file has the edit plus the
original secret.

## 6. Mellum within rate limits · ~1 h

- [ ] Run the full pipeline (heuristics → Mellum) once at `session/new`; cache verdicts by value hash.
- [ ] Mid-session, send only unseen candidates to Mellum; fail closed (mask) when there's no verdict.
- [ ] Re-sanitize only files whose hash changed.
- [ ] Show progress, e.g. `Gateway: scanned 142 files, masked 17 values`.

## 7. Session lifecycle and edge cases · if time

- [ ] `session/close`: final sync, then delete the shadow dir.
- [ ] Multiple sessions (one shadow dir each); `session/list` / `session/load` round trips keep the mapping.
- [ ] Cancel mid-turn (`session/cancel`), downstream crash.
- `terminal/*` is not used by Copilot: its shell runs inside the agent with the shadow `cwd`, which is safe as
  long as the real path never leaks to it (step 2).

## 8. Demo prep · ~1 h

- [ ] Demo repo with a `.env`, an internal host in YAML, an IBAN in a fixture, and a decoy
      (`pk_live` key or a hash).
- [ ] Script: ask for a refactor → real diff in Air → agent-side log full of placeholders.
- [ ] README section with the `acp.json` snippet.
