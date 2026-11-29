# JetBrains Air integration checklist

Goal: ship the gateway as an **ACP proxy agent** named **Co-Co Mellum** for the +10% bonus. Air talks to the
gateway as if it were a normal agent. The gateway forwards everything to a real coding agent (GitHub Copilot
CLI) that only ever works on a sanitized shadow copy of the repo, and restores real values in everything that
comes back.

```text
JetBrains Air  ──ACP / stdio──▶  Co-Co Mellum   ──ACP / stdio──▶  Copilot CLI (copilot-acp --acp --stdio)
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

Register the gateway in `~/.jetbrains/acp.json`, then restart the IDE:

```bash
bin/install-air            # or: bin/install-air "Other Name"
```

It merges one entry pointing at this checkout's `bin/gateway-acp` (absolute path, Air needs one) and keeps
other agents and any `env`/`args` on the entry. [`air/acp.json`](../air/acp.json) shows the shape for doing it
by hand. Without `--downstream`, `gateway-acp` runs `copilot-acp --acp --stdio`, found via `$COPILOT_ACP`,
`PATH`, then `~/.local/bin`; pass `--downstream CMD ...` in `args` to use another agent.

Never put `MELLUM_KEY` into the committed file. If the gateway needs it, add an `"env"` block only in your
local `~/.jetbrains/acp.json`.

> **Rule:** stdout carries ACP messages only. Every log line goes to stderr or a log file, or the stream breaks.

Traffic logs: `acp-<time>-<pid>.jsonl` in `$MPG_LOGS`, else `$MPG_CACHE/logs` (default `~/.cache/mpg/logs`; dir
0700, files 0600, they hold real unsanitized traffic). Summary of the newest one (the live gateway's
`acp-live-*.jsonl` in the same dir are not picked): `python3 gateway/acp_log_summary.py [LOG]`.

Code: `gateway/acp_proxy.py` (transport, `--transparent` = step 1 behaviour), `gateway/acp_gateway.py` (privacy
rules), `gateway/shadow.py` (shadow copy, sync), `gateway/sandbox.py` (bwrap around the agent). Test without the
IDE:

```bash
python3 gateway/acp_smoke.py --cwd REPO --prompt "Run exactly this shell command: cat .env" \
  -- bin/gateway-acp
```

Requirements: `bwrap` (bubblewrap) and a GitHub login for Copilot, either `gh auth login` or
`COPILOT_GITHUB_TOKEN` in the `env` of your local `~/.jetbrains/acp.json`. The sandboxed Copilot does not use
Copilot's own keyring login.

Env vars: `MPG_CACHE` (default `~/.cache/mpg`), `MPG_DETECTOR` (a `gateway/detector_registry.py` key, default `pre_mellum`),
`MPG_PERMIT_ALLOW_ALL=1` (lift the allow-all block), `MPG_LOGS` (log dir), `MPG_ACP_LOG` (log path),
`MPG_SANDBOX=0` (no sandbox; the agent then starts in `$MPG_CACHE/shadow`, not in the gateway's cwd),
`MPG_SANDBOX_RO`/`MPG_SANDBOX_RW` (extra paths for the sandbox), `COPILOT_GITHUB_TOKEN`.

## Overview

| Step | Task | Time | Priority |
|------|------|------|----------|
| 0 | Pick downstream agent | ~10 min | ✅ done (Copilot CLI) |
| 1 | Transparent logging proxy | ~1 h | ✅ done |
| 2 | Shadow workspace + seal off the real repo | ~1.5–2 h | ✅ done (checked in Air) |
| 3 | Restore on the way back (streaming-safe) | ~1–1.5 h | ✅ done (Air check pending) |
| 4 | Secrets in the prompt never reach Copilot | ~1–1.5 h | ✅ silent masking done (Air check pending); dialog open |
| 5 | Sync edits back to the real repo | ~1–1.5 h | ✅ done (Air check pending) |
| 6 | Mellum within rate limits | ~1 h | partly done (verdict cache, Mellum2 only at session start) |
| 7 | Session lifecycle and edge cases | if time | Robustness |
| 8 | Demo prep | ~1 h | Must — don't skip |

**Minimum viable bonus:** steps 0–3 and 5.

Second mode, built: [`live-gateway/`](../live-gateway/README.md) (**Co-Co Mellum Live**, `bin/gateway-live`). Copilot
works on the real repo, and a local HTTPS proxy masks Copilot's own model requests and restores the streamed
answers; see [`live-gateway.md`](live-gateway.md). The earlier plan for an OpenAI-compatible BYOK endpoint,
[`llm-api-proxy-plan.md`](llm-api-proxy-plan.md), was not built and is kept as history.

---

## 0. Pick the downstream agent · ✅

- [x] Copilot works in Air directly (registry agent "GitHub Copilot", no gateway).
- [x] Downstream command: `~/.local/bin/copilot-acp --acp --stdio` (see Setup). Answers `initialize` and
      `session/new` immediately; stdout is clean JSON.

Don't use `npx @github/copilot-language-server --acp` (what Air itself runs): started outside Air it printed
nothing for more than 2 minutes.

## 1. Transparent logging proxy · ✅

- [x] `gateway/acp_proxy.py`: spawn the downstream agent, relay JSON lines both ways; its `Router` hands every
      message to `Gateway.from_air` / `Gateway.from_agent` (`gateway/acp_gateway.py`) for the later steps.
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
- [x] All `mcpServers` dropped from every Air → agent message (Air only sends `jetbrains_air_ide`, in
      `session/new` and `session/load`). The shadow is also built for the unstable `session/fork` and
      `session/resume`; any of these four without a `cwd` gets an error.
- [x] Air's `fs` and `terminal` client capabilities are hidden from the agent in `initialize`, and any `fs/*` or
      `terminal/*` request from the agent gets an error and never reaches Air: Air would run it on the real
      repo and send the real content back unmasked. Copilot never uses them (finding 1); other agents might.
- [x] Permission requests with paths outside the shadow dir (and outside the session's own `additionalRoots`
      skill dirs) are answered `reject_once` by the gateway and never reach Air; Air gets a "Co-Co Mellum:
      blocked …" line. Relative paths count from the shadow dir (`../../maps/x.json` is outside), paths starting
      with `~` or `$` are outside, and an `additionalRoots` entry that covers `$HOME` or the cache, or lies inside
      the cache, is ignored.
- [x] `allow_all` decided: **blocked**. `session/set_config_option allow_all=on` and the `/allow-all`, `/yolo`,
      `/permissions` commands get an error, and those commands are removed from Air's command list.
      `MPG_PERMIT_ALLOW_ALL=1` lifts it.
- [x] Detector: `starter/detectors.py` `regex` by default (no Mellum yet). Superseded by the next item.
- [x] 2026-11-29: the teammate's detectors via `gateway/detector_registry.py`, default `pre_mellum`. `build()` runs
      it on the whole repo (Mellum2 decides step 1's ASK candidates within `GATEWAY_BUDGET_S`, default 45 s here,
      since the build blocks `session/new`; answers cached in `$MPG_CACHE/mellum-answers`). Prompts get step 1
      plus the verdict file (no Mellum2 call per prompt). Verdicts are shared with the live gateway and the IDE
      through `$MPG_CACHE/verdicts/<project tag>.json` (`gateway/verdicts.py`). Put `MELLUM_KEY` in the acp.json entry's
      `env`; without it every ASK is masked. The agent never sees it (`MELLUM_*`, `GATEWAY_*` are scrubbed).
- [x] Failing to build the shadow (missing `cwd`, `cwd` containing the cache) returns an error to Air; the real
      `cwd` is never forwarded as a fallback, and the failed folder is not kept for path rewriting.
- [x] Fail closed in the transport: with the privacy rules on, a line that isn't a JSON object is dropped, and a
      message the rules fail on is never forwarded (a request gets an error reply, a response becomes an error
      response, so nobody waits forever). When either side of the relay ends, the agent is stopped.
- [x] The downstream agent gets the gateway's environment minus `MELLUM_*`, `MPG_*`, `GATEWAY_*`: Copilot runs
      `env` unprompted, so it would otherwise see `MELLUM_KEY` once it is set in `acp.json`.
- [x] Check in Air: shadow built, `cwd` rewritten, `jetbrains_air_ide` dropped, and
      `cat conf/5fb5a784.env` (bench repo `02dfa7ec`) shows `<SECRET_N>` in Air's tool card (2026-11-28).

**Done when:** asking the agent to print `.env` shows `<SECRET_N>`, its `pwd` shows the shadow path, and no
`jetbrains_air_ide` tools are available to it. ✅ All three verified live with Copilot CLI 1.0.117; no real
secret appeared anywhere in the traffic log.

### Security hole: relative paths (found and fixed 2026-11-28) ✅

The hole: Copilot's own path check, which the gateway relied on, **misses relative paths**. `cat ../../maps/*.json`
ran with no permission request, in default mode as well as with `--allow-all-tools`, and returned mapping
contents (the real values) to the agent. The mapping files sit two levels above the shadow dir. Absolute paths
(`/etc/hostname`, `~`, `$HOME`, `/home/dirt/...`) are still flagged, in both modes.

The fix (`gateway/sandbox.py`, on by default): the downstream agent runs under **bubblewrap** (`bwrap`) and sees
only:
- `/usr`, `/etc` (read-only, plus `/bin`, `/lib`, … links)
- its own binary directory (read-only)
- `$MPG_CACHE/shadow` (the sanitized copies) and `$MPG_CACHE/agent` (its own home and cache)

Everything else is hidden: `$HOME`, `/tmp` and `/run` are empty tmpfs, so mapping files, traffic logs, real repos
and keyrings don't exist for it. The network stays on (Copilot needs it).

- **Copilot gets its own state dir:** `COPILOT_HOME`/`COPILOT_CACHE_HOME` → `$MPG_CACHE/agent/`. Not `~/.copilot`,
  which holds transcripts of earlier direct sessions with real values, and not `~/.config/github-copilot` (IDE
  tokens).
- **Login without the keyring:** Copilot normally keeps its token in the desktop keyring (D-Bus), which must not be
  reachable (it would expose the whole keyring). The gateway passes `COPILOT_GITHUB_TOKEN` (from the env, else
  `gh auth token`) with `--secret-env-vars`, so Copilot strips it from every shell it runs.
- **Fail closed:** without `bwrap` the gateway refuses to start. `MPG_SANDBOX=0` runs unsandboxed (e.g. macOS),
  with a warning. `MPG_SANDBOX_RO`/`MPG_SANDBOX_RW` add paths for other agents.

Verified live (Copilot CLI 1.0.117, through `bin/gateway-acp`, token from `gh`):
- `cat ../../maps/*.json` → "No such file or directory"; the cache dir inside contains only `agent` and `shadow`.
- `env | grep -c GITHUB` → `0`, and the token is in no log.
- A normal edit still syncs with the real secret kept.
- Offline tests: `gateway/test_sandbox.py` (the bwrap view, also with the real bwrap when it can run) and
  `SandboxTest` in `gateway/test_acp_gateway.py` (token and home handling).

- [ ] For real use, set a fine-grained token with only the "Copilot Requests" permission as `COPILOT_GITHUB_TOKEN`
      in the local `~/.jetbrains/acp.json` `env`, instead of the broad `gh` token (scopes `repo`, `gist`, …).
- [ ] Decide whether to allow `--allow-all-tools` now that reads are contained (no click per edit/command).
      Caveat: deletions sync, so an unchecked `rm -rf src/` in the shadow deletes `src/` in the real repo at turn
      end. Option: refuse to sync a turn that deletes more than a few files.

### Findings from step 2

- **Copilot checks absolute paths inside shell commands too**: `cat /etc/hostname` triggers the same "Access
  paths outside trusted directories" request as its file viewer, so the gateway's reject covers both. It does
  **not** check relative paths; the sandbox covers those (see above).
- **A rejected tool call ends Copilot's turn** ("Operation cancelled by user", `stopReason: end_turn`), even if the
  prompt had more steps. Keep demo prompts to one thing per turn.
- **Copilot runs `env` on its own** when asked about ".env" files; the process environment is a leak channel
  (handled by scrubbing, see above). Air's environment also gives it `SSH_AUTH_SOCK` and `GIT_ASKPASS`.
- **Copilot refuses to print `.env` "verbatim"** in its answer (safety). Use a shell command (`cat .env`) or an edit
  task in the demo; the tool output shows exactly what the agent saw.
- **Copilot's built-in GitHub MCP server stays** (remote GitHub API, not the local disk). `--disable-builtin-mcps`
  on the downstream command would remove it too.
- Edits reach the real repo only at the end of a turn (step 5). Mid-turn, Air's diff view already shows real
  values and paths, but the real file is still unchanged.

## 3. Restore on the way back · ✅

- [x] Every `AGENT→AIR` string goes through `restore()` (skips `id`, `method`, `jsonrpc`, `sessionId`,
      `toolCallId`), with the mapping of **that message's session**: placeholder numbers are per workspace, so
      `<SECRET_1>` means different values in two repos. Responses are tied to their session through the Air
      request id. Messages without a session (e.g. a `session/list` result) get paths restored for every
      workspace and placeholders only when there is a single workspace.
- [x] Streaming-safe restore for `agent_message_chunk` and `agent_thought_chunk`: per session, the longest
      trailing piece that could still become a placeholder (`<`, `<SEC`, `<SECRET_12`) or a shadow path is held
      back and prepended to the next chunk. It is released before any other message of that session (tool call,
      permission request, turn end), so the order in Air stays intact.
- [x] Shadow paths → real paths as a plain substring of the path **without** the leading `/` (also covers git
      diffs `a/home/...`), restored to the path as Air spelled it (symlinks included). Covers finding 5,
      `sessions[].cwd` in `session/list` results, and permission requests shown to Air.
- [x] Offline tests (steps 2–5, the proxy, and `bin/gateway-acp` with a fake agent):
      `MPG_DETECTOR=regex python3 -m unittest discover -s gateway -p 'test_acp_*.py' -v`; the whole `gateway/`
      suite: `MPG_DETECTOR=regex python3 -m unittest discover -s gateway -p 'test_*.py'`.
- [ ] Check in Air, 📸 screenshot for the demo.

**Done when:** Air's chat, tool cards and diffs show real values and real paths while the agent log shows only
placeholders and shadow paths. ✅ Verified live with Copilot CLI 1.0.117 via `acp_smoke.py`: tool output and
Copilot's own reply showed the real password on Air's side (6×, no placeholder, no shadow path); the agent side
of the log had 0 real secrets, 6 placeholders, 0 real repo paths.

Demo prompt that works: `Run exactly this shell command and nothing else: pwd && cat config/app.yaml. Then reply
with two lines: the directory printed by pwd, and the last line of the yaml output, both copied character for
character.` Copilot refuses prompts that mention `.env` contents or name a key type ("Stripe key").

## 4. Secrets in the prompt never reach Copilot · ✅ silent masking (dialog: open question)

Done (2026-11-29): **silent masking**. Before `session/prompt` is forwarded, the gateway masks the text blocks and
the text of attached files and selections (`resource.text`) with `Workspace.mask_text`, exactly like the shadow
copy: the user's secrets, detector hits minus the allowlist, every value already in the mapping, and literal
`<SECRET_N>` text. New values get new placeholders, saved to the mapping, so the reply shows the real value in Air
and the agent's edits restore at sync (step 5). Paths in `resource` / `resource_link` URIs that point into the real
repo are rewritten to the shadow copy like every other string. Attachments without text (a `blob`) can't be
checked and are left out, and so is a block of a type ACP doesn't define. Air gets one line: "🔒 masked N value(s) in your prompt before sending it to the agent",
plus the attachments left out. If masking fails (detector error, corrupt rules file), the prompt is refused with an
error and nothing reaches the agent. Images and audio blocks are passed on unchanged.

- [x] Mask typed text and attached text; rewrite attachment paths; leave out blobs; notice in Air; fail closed.
- [x] Offline tests (`GatewayTest.test_prompt_*` in `gateway/test_acp_gateway.py`, and `SmokeTest` in
      `gateway/test_acp_tools.py` through `bin/gateway-acp`).
- [ ] Check in Air: attach a file in Air and read the log to confirm the `resource` block format matches.

Open product question: a **dialog** instead of silent masking, so a user can send a typed secret on purpose. To Air
the gateway *is* the agent, and an ACP agent may send `session/request_permission` while Air waits on
`session/prompt`; Air renders it like Copilot's "Access paths outside trusted directories" prompt. The sketch, if
the team wants it:

- [ ] **Spike in Air first:** does Air render a permission request for a tool call the gateway made up, show our
      option names, and accept four options (`send` "Send as is", `send_always` "Send as is, don't ask again
      this session", `mask` "Replace with placeholders", `cancel` "Don't send")?
- [ ] **Don't wait inside `from_air`:** Air's answer comes back on the same AIR→AGENT pump, so waiting there
      deadlocks. Park the prompt; release it when the answer to our request id arrives. `session/cancel` while
      waiting counts as cancel; afterwards update the tool call to `completed`/`failed` so Air's card closes.

## 5. Sync edits back to the real repo · ✅

- [x] Snapshot at build time: per file, the hash of the sanitized shadow file and of the real file
      (`Workspace.snapshot`).
- [x] At turn end (the `session/prompt` result, any `stopReason`): hash-diff the shadow copy against the
      snapshot, restore changed and new files (placeholders and shadow paths), write them atomically to the
      real paths (keeping the real file's mode), mirror deletions and remove directories they emptied. This is
      the only route: Copilot edits on disk with `apply_patch` and never calls `fs/write_text_file` (finding 1).
- [x] Air gets a line before the turn ends: "Co-Co Mellum: synced to your repo: `config/app.yaml` (edited), …".
- [x] Safety: a file is **skipped with a ⚠️ line in Air** instead of written when
      - the real file changed during the turn (conflict)
      - a new shadow file would overwrite a real file that was never in the copy (e.g. one skipped for size)
      - it contains an unknown placeholder or a damaged one (`<SECRET_` and a number without the closing `>`)
      that the real file doesn't already contain
      Skipped dirs (`.git`, `node_modules`, …) and symlinks are never synced. Literal `<SECRET_N>` text already in
      a real file (a README) has a placeholder of its own that restores to the literal, so it syncs unchanged.
- [x] Errors never hide what was synced: a file whose real path goes through a symlinked directory is not
      touched, and it, a failed write or delete, and a failure to apply changed user rules are listed as
      "⚠️ sync error: …" in the same Air line as the files that were synced.
- [x] Offline tests: `SyncTest` in `gateway/test_acp_gateway.py` (command in step 3).
- [ ] Check in Air.

**Done when:** the agent edits a config file containing a secret, and the real file has the edit plus the
original secret. ✅ Verified live with Copilot CLI 1.0.117 via `acp_smoke.py`: "rename `user` to `username`, add
`port: 5432`" in `config/app.yaml`. The real file got both changes and kept the real password, the shadow file
has `<SECRET_1>`, and the agent side of the log had 0 real secrets.

### Findings from step 5

- **Copilot asks permission for every file edit** ("Update file", path inside the shadow, so the gateway passes it
  on with the real path). With `allow_all` blocked, the user clicks once per edit in Air; Air's "allow always"
  option, if offered, avoids that.
- **A skipped file stays different** between shadow and real repo; it is reported again at the end of every turn
  until the shadow is rebuilt (new gateway process). The rebuild discards the agent's unsynced change, so the ⚠️
  line names the shadow file to copy it from first. Re-syncing the shadow from the real repo mid-session is
  step 6 ("re-sanitize only files whose hash changed").
- **Edits made after the last turn ended** (none expected; Copilot only works during a turn) would wait for the
  next turn's sync. `session/close` sync is in step 7.
- **User rules (IDE plugin, 2026-11-29).** `build()` and `sync()` apply the user's marks. See "User rules from
  the IDE plugin" at the end.

## 6. Mellum within rate limits · partly done

- [x] Run the full pipeline (heuristics → Mellum) once at `session/new`; cache verdicts by value hash. Done
      2026-11-29: `build()` runs `pre_mellum` within `GATEWAY_BUDGET_S` (45 s); verdicts go to
      `$MPG_CACHE/verdicts/<project tag>.json` (`gateway/verdicts.py`), shared with the live gateway and the IDE.
- [x] Mid-session, fail closed (mask) when there's no verdict. Done differently: prompts never call Mellum2; they
      get step 1 plus recorded verdicts, and anything unsure is masked.
- [ ] Re-sanitize only files whose hash changed.
- [ ] Show progress, e.g. `Gateway: scanned 142 files, masked 17 values`.

## 7. Session lifecycle and edge cases · if time

- [ ] `session/close`: final sync, then delete the shadow dir.
- [ ] Multiple sessions (one shadow dir each); `session/list` / `session/load` round trips keep the mapping.
- [ ] Cancel mid-turn (`session/cancel`), downstream crash.
- `terminal/*` is not used by Copilot: its shell runs inside the agent with the shadow `cwd`, which is safe as
  long as the real path never leaks to it (step 2). The gateway refuses `fs/*` and `terminal/*` anyway (step 2).

## 8. Demo prep · ~1 h

- [ ] Demo repo with a `.env`, an internal host in YAML, an IBAN in a fixture, and a decoy
      (`pk_live` key or a hash).
- [ ] Script: ask for a refactor → real diff in Air → agent-side log full of placeholders.
- [x] The `acp.json` entry: [`air/acp.json`](../air/acp.json), written by `bin/install-air`, described in
      "Setup" above and listed in `AGENTS.md`.

## User rules from the IDE plugin · ✅ (offline tests; not yet checked in Air)

Added 2026-11-29. The IntelliJ plugin ([`ide-plugin/`](../ide-plugin/README.md)) lets the user correct the
masking from the editor. *Not a Secret* is allowed on any value, token formats included. *Mark as Secret* masks a
selected value everywhere. The plugin writes these marks to
`$MPG_CACHE/rules/<name>-<sha256(realpath)[:10]>.json` (same tag as the shadow map, dir 0700, file 0600) through
`gateway/rules.py`. The plugin doesn't install or register the agent; `bin/install-air` stays the way to do that.
The project folder opened in the IDE must be the folder Air passes as `cwd`, because the rules are keyed by its
real path.

How `gateway/shadow.py` uses the file:

- `Workspace.__init__` takes `Rules.for_project(self.real)`. Reading it costs one `stat` per build or sync, and
  the file is reloaded when its mtime, size or inode changes.
- `build()`, pass 1: per file, the detector spans are cut per line (`rules.split_lines`), then `rules.apply`
  drops allowlisted spans and adds every occurrence of every user secret.
- `build()`, pass 2: every value masked anywhere (this build plus the existing mapping, minus allowlisted ones)
  is masked at every occurrence in every file, like the live vault. The plugin shows these values as `known`.
  This pass runs even without a rules file.
- `sync()` ends with `_apply_rule_changes()` when the rules changed since the build or the last sync. A newly
  marked value becomes a placeholder. A value taken off the allowlist is masked again (the detector reruns on
  the copy, and mapping values are matched). A placeholder whose value is now allowlisted becomes the value
  again, and the mapping keeps it, so a placeholder the agent already saw still restores. Files in a sync
  conflict get the same treatment but keep their snapshot, so the conflict is still reported. The real repo is
  never touched, and the rewrite isn't synced back as an agent edit.
- A mark made in the IDE therefore reaches the agent at the end of the current turn, without restarting
  `gateway-acp`.
- A corrupt rules file fails closed: `session/new` gets an error (no shadow is built), a prompt is refused (it
  can't be masked), and at turn end the agent's edits are still synced while the rules error is listed in
  Air's sync line. No rules file means no user rules.

Tests: `gateway/test_shadow_rules.py` (command in step 3). The `starter/` image and the score are not affected.

- [ ] Check in Air: mark a value in the IDE during a session; after the turn, the agent-side log shows
      `<SECRET_N>` for it (and the plain value for an allowlisted one).
