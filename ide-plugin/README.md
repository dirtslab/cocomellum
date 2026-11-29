# Co-Co Mellum IntelliJ plugin

The Co-Co Mellum gateways (`gateway-acp`, `gateway-live`) mask secrets before the coding agent in JetBrains Air
sends your code to a model. This plugin shows you, **in the editor**, exactly which values they mask, and lets
you correct them on the spot. Right-click a false positive and choose *Not a Secret*, or select a value the
detector missed and choose *Mark as Secret*. The gateways follow your marks without a restart: `gateway-live`
from the next request the agent sends, `gateway-acp` from the end of the current turn.

The plugin doesn't reimplement detection. It runs the gateway's own detector and rules code through a small
Python bridge, so the editor and the gateway always agree.

Design notes and checklist: [`../notes/ide-plugin.md`](../notes/ide-plugin.md).

## What it does

### Scan on demand

| Action | Where | What it does |
|---|---|---|
| **Scan File for Secrets** | <kbd>Ctrl+Alt+Shift+M</kbd>, *Tools → Co-Co Mellum*, editor right-click menu | highlights every value the gateway masks in the current file. It scans the text on screen, unsaved edits included |
| **Scan for Secrets** | Project view right-click menu, on files and folders | the same for every file you selected, folders recursively. It skips `.git`, `.hg`, `.svn`, `node_modules`, `build`, `out`, `.gradle`, `.idea`, `.venv`, `venv`, `__pycache__`, binary files and files over 5 MB |
| **Clear Secret Highlights** | *Tools → Co-Co Mellum*, editor right-click menu | removes every highlight in the project. Your marks stay |

Scans run as cancellable background tasks with a progress bar. Cancelling a scan the bridge is working on
restarts the bridge, so the detector stops (and stops spending Mellum2 quota). The plugin never scans on every
keystroke, because with `pre_mellum` or `mellum` that would use up the team's shared Mellum2 quota.

### Highlight colors

| Look (default) | Source | Meaning |
|---|---|---|
| **Red** rounded box, red error-stripe mark | `detector` | the detector (`MPG_DETECTOR`) found it in this file |
| **Red** rounded box, red error-stripe mark | `known` | a value the gateways already masked in this project (in another file or an earlier session). They mask it at every occurrence |
| **Purple** rounded box, purple error-stripe mark | `user` | you marked this value as secret |

Every highlighted line has a lock icon in the gutter. The tooltip says why the value is masked, for example
*"Secret — Co-Co Mellum masks this before it reaches the model. Right-click → Not a Secret"*. The box and
background cover exactly the masked value, not the whole line. Light and dark defaults are registered for every
bundled scheme (Default, Light, Classic Light, Darcula, Dark, Islands Dark, Darcula Contrast). With any other scheme
the plugin falls back to the same colors, picked by the editor background, so the box is never invisible. You can
change both colors in *Settings → Editor → Color Scheme → Co-Co Mellum*.

Highlights belong to the document, not to an editor tab. Split views show them, and they come back when you
reopen a file (as long as its text hasn't changed). Typing inside a highlight removes it, because the value it
stood for is gone; rescan to check the new text. Edits next to a highlight just move it.

### Correct it: Not a Secret, Mark as Secret, Unmark

| Action | How | Effect |
|---|---|---|
| **Co-Co Mellum: Not a Secret** | right-click **any** highlight (top of the menu), or <kbd>Alt+Enter</kbd> on it | the value is never masked in this project again, in the IDE and in both gateways |
| **Co-Co Mellum: Mark as Secret** | select a value, right-click | the value is masked at **every** occurrence in the project, in every file |
| **Co-Co Mellum: Unmark Secret** | right-click a purple highlight, or <kbd>Alt+Enter</kbd> on it | takes back a value you marked |

- **You can override anything.** *Not a Secret* works on every highlight from every source, including
  hard-coded token formats like AWS access keys or GitHub tokens. Nothing asks you to confirm.
- *Not a Secret* also works on a plain single-line selection with no highlight on it. That covers a value a
  gateway masks that the IDE doesn't show (see [Limits](#limits-and-troubleshooting)). If you right-click inside
  a highlight, or your selection overlaps it, the highlight wins. A selection that only touches a highlight (a
  selection that ends where a highlight starts leaves the caret on its edge) acts on the selected text.
- *Mark as Secret* is enabled only for a single-line selection of at least 4 characters that isn't blank and
  doesn't contain a gateway placeholder (`<SECRET_N>`). When it is disabled, the status bar says why.
- The right-click menu acts on the highlight **under the mouse**, even when the caret is somewhere else.
  <kbd>Alt+Enter</kbd> acts on the highlight at the caret.
- Marks are **by value, not by location**, like the gateway's "one value, one placeholder" rule. The latest
  action wins: marking a value as secret takes it off the allowlist, and the other way round.
- After every mark or unmark, the plugin rescans every file that has highlights, plus the current one, so all
  occurrences update at once.

### Tool window

The **Co-Co Mellum** tool window (right side) lists the current project's rules in two lists, *Marked as secret*
and *Not a secret*. It shows only short hints (`db-…, 16 chars`), never the values. Select an entry and click
**Remove** to delete it; the highlights are rescanned. Click **Refresh** after changing the rules from somewhere
else. The path of the rules file is shown at the bottom and can be copied.

### Notifications

After each scan, a balloon in the **Co-Co Mellum** notification group sums up the result:
*"app.yaml: 4 secrets (1 marked by you, 1 known from other files)"*, *"app.yaml: no secrets found"*, or
*"12 files scanned: 5 secrets in 3 files"*. A file that wasn't scanned (it changed during every attempt, or
IntelliJ can't load it as text) is named as not scanned, never counted as "no secrets". If something fails
(Python not found, no Co-Co Mellum checkout, a detector error, a timeout), an error balloon says what went wrong
and has an **Open settings** link.

## Shared with the gateways

Your marks change what the gateways send, not just what the editor shows. They go into a per-project
**rules file** that both gateways read through the same module, `gateway/rules.py`:

| Gateway | Marked as secret | Not a Secret | When a change applies |
|---|---|---|---|
| `gateway-acp` (shadow copy, `gateway/shadow.py`) | masked at every occurrence in the shadow copy the agent works on | the detector span is dropped; no placeholder | at the end of the current turn (`sync()` rewrites the shadow copy), or the next build |
| `gateway-live` (MITM proxy, `live-gateway/live_vault.py`) | added to the project vault: masked in every request (prompts, tool output, system prompt), restored in replies | never learned, never matched as a known value | the next request |

Both gateways check the rules file on every request or sync and reload it when it changes, so **a mark in the IDE
applies to a running Air session without restarting anything**. Placeholders the model has already seen keep
restoring, even after you allowlist their value. Without a rules file, the gateways behave as before.

The plugin doesn't install or register the Air agent. Use `bin/install-air` for that (see
[`../notes/air-integration-checklist.md`](../notes/air-integration-checklist.md)).

## How it works

```text
 IntelliJ editor ──actions──▶ plugin (Kotlin, this directory)
                                 │  JSON lines over stdin/stdout
                                 │  one long-lived child process per IDE
                                 ▼
                       gateway/ide_bridge.py ──▶ detectors.REGISTRY[MPG_DETECTOR]   the gateway's detector
                                 │            ├─▶ gateway/rules.py                    allowlist + your secrets
                                 │            └─▶ shadow map + live vault             "known" values
                                 ▼  writes (marks)
         $MPG_CACHE/rules/<project>-<sha256(realpath)[:10]>.json      dir 0700, file 0600, outside the repo
                                 ▲  reads, reloads on change
               ┌─────────────────┴──────────────────┐
       gateway/shadow.py                   live-gateway/live_vault.py
       (gateway-acp)                       (gateway-live)
```

1. An action captures the document text in a read action and sends it to the bridge with the project root
   (`project.basePath`, the folder Air gives the agent as its working directory) and the file's path relative
   to it.
2. The bridge runs the configured detector on that text, cuts every span at line breaks, and applies the rules:
   allowlisted spans are dropped, and every occurrence of every value you marked is added. It then adds every
   occurrence of a value the gateways already learned for this project (`known`): the values in the shadow map
   (`$MPG_CACHE/maps/<tag>.json`) and in the live vault (`$MPG_CACHE/live/vaults/<tag>.json`).
3. Overlapping or touching spans are merged into one, because the gateways mask the union with one placeholder.
   The strongest source wins (`user` > `detector` > `known`). A merged span lists its pieces in `parts`. Not a
   Secret allowlists every piece, and Unmark removes the pieces you marked, because the merged text matches no rule.
4. The plugin puts the highlights on the document's markup model, on the EDT. If the document changed during the
   scan, it scans again (up to 3 times), so highlights never land on stale offsets.

### The bridge process

- Started lazily the first time the plugin needs it: `<python> -u <checkout>/gateway/ide_bridge.py`. One process
  serves the whole IDE. That avoids Python startup on every scan and keeps the detector's caches warm.
- The first request to every new bridge is `hello`. If the bridge speaks another protocol version (a checkout
  that doesn't match the plugin) or doesn't have the configured detector, it is stopped and every action fails
  with an error balloon that says so.
- Requests can come from any thread and are matched to answers by `id`. The bridge handles one request at a
  time, so one writer thread sends them in order, the next only after the bridge answered the previous one. It
  never writes while holding the lock, so a write stuck on a full pipe can't block a timeout, a settings change or
  IDE shutdown.
- Timeouts: the scan timeout from the settings (default 300 s) for `scan`, 30 s for the other requests, counted
  from when the request is sent. Time spent waiting behind other requests (a mark behind a long `mellum` scan)
  doesn't count. A bridge that times out is killed, and the next request starts a new one. A bridge that crashes
  is replaced the same way. The bridge is killed when the IDE exits and restarted when you apply a settings change.
- The bridge keeps the real stdout for the protocol only. It points fd 1 and `sys.stdout` at stderr, so a stray
  `print` in a detector can't corrupt the stream. Its stderr goes to the IDE log at debug level.
- `bin/cocomellum-bridge` starts the same bridge from a shell (`$COCOMELLUM_PYTHON`, else `python3`), which is
  handy for trying the protocol by hand.

### Bridge protocol (v1)

One JSON object per line on stdin, one answer per line on stdout, matched by `id`.

| `op` | Request fields | Answer (`"ok":true` plus) |
|---|---|---|
| `hello` | none | `protocol` (1), `detector` (the active one), `detectors` (all REGISTRY keys) |
| `scan` | `project`, `path`, `text` | `spans`: `[{start, end, source[, parts]}]` in UTF-16 offsets into `text`; `rules_path` |
| `mark_secret` | `project`, `value` | nothing. Refused if the value is empty, multi-line, shorter than 4 characters or looks like a placeholder |
| `mark_not_secret` | `project`, `value` | nothing. Any non-empty value is accepted |
| `unmark` | `project`, and `value` or `sha256` | `removed`: whether the value was in either list |
| `list_rules` | `project` | `rules_path`, `secrets` and `not_secrets` as `[{id, hint}]`, where `id` is the sha256. Never the raw values |

Any failure answers `{"id": …, "ok": false, "error": "…"}` and the bridge keeps running. A detector exception is
reported as an error. The bridge never falls back to "no secrets". At EOF on stdin, it exits with status 0.

```console
$ printf '%s\n' '{"id":1,"op":"hello"}' \
    '{"id":2,"op":"scan","project":"/tmp/demo","path":"config/app.yaml","text":"password: hunter2xyz\n"}' \
  | MPG_DETECTOR=regex MPG_CACHE=$(mktemp -d) bin/cocomellum-bridge
{"id":1,"ok":true,"protocol":1,"detector":"regex","detectors":["entropy","mellum","noop","pre","pre_mellum","pre_strict","regex"]}
{"id":2,"ok":true,"spans":[{"start":10,"end":20,"source":"detector"}],"rules_path":"/tmp/tmp.…/rules/demo-….json"}
```

Environment of the bridge: `MPG_DETECTOR` (default `pre_mellum`, any name in `gateway/detector_registry.py`),
`MPG_CACHE` (default `~/.cache/mpg`), and the Mellum2 detectors' own variables, which only they read:
`MELLUM_KEY`, `MELLUM_URL`, `MELLUM_MODEL`, `MELLUM_THREADS`, `MELLUM_RETRIES`, `GATEWAY_BUDGET_S` (default 45 for
`pre_mellum` here) and `MELLUM_CACHE` (default `$MPG_CACHE/mellum-answers`, so rescanning an unchanged file costs
no tokens). Verdicts are shared per project with both gateways through `$MPG_CACHE/verdicts/<project tag>.json`
(`gateway/verdicts.py`, value hashes only): an IDE scan uses a value's recorded verdict instead of asking Mellum2,
and records the answers it gets, so a highlight matches what Copilot sees. The first verdict for a value wins,
except that a verdict from the repo's docs (recorded by a gateway, which sees the whole repo) outranks Mellum2's.
A value with no answer (no key, timeout) is highlighted and not recorded. Delete the file to have every value
asked again. Values a gateway already masked show as `known`. The plugin sets `MPG_DETECTOR` from the settings,
and `MPG_CACHE` and `MELLUM_KEY` when the settings give them. Everything else, and those two when their setting
is empty, comes from the IDE's environment.

### The rules file

```text
$MPG_CACHE/rules/<name>-<sha256(realpath)[:10]>.json
```

`<name>` is the project folder's name. The tag is the same one `shadow.Workspace` uses for the shadow map and
`live_vault.VaultSet` uses for the vault, so all three files of a project sit side by side.

```json
{"version": 1,
 "project": "/home/me/code/demo",
 "secrets": ["db-internal.corp"],
 "not_secrets": [{"sha256": "9f2c…", "hint": "AKI…, 20 chars"}]}
```

- **Why secrets are stored raw:** the gateways have to find every occurrence of a marked value in the text they
  send, and you can't search text for a hash. The live vault and the shadow map already keep raw values at the
  same protection level.
- **Why allowlist entries are only hashes:** to drop a span, the gateways only need to check whether the hash of
  the span's text is on the list. Storing a false positive (or a real key you chose to send) in plain text would
  only make one more copy of it. The hint is there so the tool window can show something recognizable.
- **Permissions and safety:** directory 0700, file 0600 from creation. Every change is a read-modify-write under
  an `flock` on a sibling `.lock` file, followed by an atomic replace, so two IDE windows or a gateway reading at
  the same time never see half a file. Readers reload when the file's mtime, size or inode changes. The file
  lives outside the repository, so it can't be committed by mistake.
- **A missing file** means no rules. **A corrupt file** makes the gateways fail closed (they raise instead of
  sending your marked values in clear). The plugin always writes valid files, so this only happens after a
  manual edit.

### Offsets and line separators

- Python counts code points, but IntelliJ counts UTF-16 code units. An emoji or another character outside the
  BMP is one code point but two units. The bridge answers in UTF-16 offsets. The plugin sends every non-ASCII
  character as a `\uXXXX` escape, so lone surrogates also arrive intact and the counts line up.
- IntelliJ keeps every document with `\n`, but the gateways scan the file's bytes, `\r\n` included. For a CRLF
  or CR file, the plugin sends the text with the file's own line separator and maps the returned offsets back to
  the document (`scan/WireText.kt`), so the detector sees what the gateways see.

### Code map (`src/main/kotlin/dev/cocomellum/plugin/`)

| Package | Contents |
|---|---|
| `bridge` | `SecretScanner` (interface and data classes), `BridgeProcess` (the child process), `ScannerProvider` (application service; tests swap in a fake) |
| `settings` | `CocoSettings` (persistent state, checkout detection), `MellumKey` (PasswordSafe), `CocoConfigurable` (settings page, Kotlin UI DSL) |
| `highlight` | `SecretHighlightService` (highlighters on the document markup model, edit listener, reopen snapshot), attribute keys, gutter icon, color settings page, right-click offset recorder |
| `scan` | `ScanService` (background scans, rule changes, rescans), `WireText` (line separators), notifications, `RulesListener` topic |
| `actions`, `intentions` | menu actions and <kbd>Alt+Enter</kbd> intentions |
| `toolwindow` | the rules tool window |

## Build and install

You need **JDK 25**; the Gradle wrapper (9.9.1) downloads everything else. Two ways to get the JDK:

- **System package (recommended):** `sudo apt install openjdk-25-jdk`. Then `./gradlew` works without
  setting `JAVA_HOME`.
- **No sudo:** use the JBR that ships with IntelliJ IDEA 2026.3:
  `export JAVA_HOME=~/.local/share/JetBrains/Toolbox/apps/intellij-idea/jbr`. Its path can change when the IDE
  updates.

The build compiles against your locally installed IDE instead of downloading the platform. `localIde` in
`gradle.properties` points to it. If your IDE lives elsewhere, override it in `~/.gradle/gradle.properties` or with
`-PlocalIde=/path/to/intellij-idea`. The plugin needs build 263 (2026.3) or newer.

```bash
cd ide-plugin
./gradlew buildPlugin            # → build/distributions/cocomellum-intellij-0.1.0.zip
./gradlew runIde                 # opens a sandbox IDE with the plugin installed
```

To install it in your IDE: *Settings → Plugins → ⚙ → Install Plugin from Disk…*, pick
`build/distributions/cocomellum-intellij-0.1.0.zip`, and restart if asked.

At runtime, the plugin needs a **Co-Co Mellum checkout** (this repository), because it runs
`gateway/ide_bridge.py` from it, and **Python 3** with only the standard library. If the open project is inside
the checkout, or `$COCOMELLUM_HOME` points to it, there's nothing to configure. Then open a file and press
<kbd>Ctrl+Alt+Shift+M</kbd>.

## Settings

*Settings → Tools → Co-Co Mellum*:

| Setting | Default | Passed to the bridge as |
|---|---|---|
| Python | `python3` | the interpreter that runs the bridge |
| Co-Co Mellum checkout | empty: `$COCOMELLUM_HOME`, else the first folder at or above an open project that contains `gateway/ide_bridge.py`. The page shows which one it found | the location of `gateway/ide_bridge.py` |
| Detector | `pre_mellum` | `MPG_DETECTOR`: `pre_mellum` (the team's rules, then Mellum2 on what they are unsure of), `pre`, `pre_strict`, `regex`, `entropy`, `noop`, `mellum`. Use the same one as your gateway, or the highlights won't match what it masks |
| MPG_CACHE | empty: the IDE's `$MPG_CACHE`, else `~/.cache/mpg` | `MPG_CACHE`. Must be the same as the gateways', or they won't see your marks |
| Mellum key | empty | `MELLUM_KEY`, read only by `pre_mellum` and `mellum`. Without it `pre_mellum` asks nothing and highlights everything its rules are unsure of |
| Scan timeout (s) | 300 | how long a `scan` may take before the bridge is restarted |

The settings are stored in `cocomellum.xml` and hold no secret. The Mellum key is kept in the IDE's password safe
(the system keychain or KeePass). It goes only into the bridge process's environment, and never into logs,
notifications or the settings XML. Bridge log lines and error messages that contain it are scrubbed, and so is a
`MELLUM_KEY` the bridge inherits from the IDE's environment when the setting is empty. Applying a settings change
restarts the bridge with the new environment.

## Tests

```bash
# Kotlin: headless platform tests, the real-bridge integration test and the stub-bridge tests
cd ide-plugin
./gradlew buildPlugin test verifyPluginStructure --console=plain   # results: build/test-results/test/*.xml
./gradlew verifyPlugin   # optional: JetBrains Plugin Verifier against the local IDE (first run downloads ~1.3 GB into ~/.pluginVerifier)

# Python: the bridge alone, or everything in gateway/ and live-gateway/ (from the repository root)
(cd gateway && MPG_DETECTOR=regex python3 -m unittest test_ide_bridge -v)
MPG_DETECTOR=regex python3 -m unittest discover -s gateway -p 'test_*.py'
MPG_DETECTOR=regex python3 -m unittest discover -s live-gateway -p 'test_*.py'
```

Every Python test uses a temporary `MPG_CACHE`; nothing is written to `~/.cache/mpg`.

- `SecretHighlightTest`, `ScanSelectedFilesTest` and `SettingsTest` run headless with a fake scanner. They cover
  highlight ranges (including an emoji before a span), *Mark as Secret* enablement (no selection, too short,
  multi-line), *Not a Secret* / *Unmark* visibility at the caret and at the right-click offset, *Not a Secret* on
  a selection next to or overlapping a highlight, marks calling the scanner and rescanning every occurrence,
  merged highlights, *Not a Secret* on a plain selection, edits inside and next to a highlight, intentions,
  *Unmark* of a value that is no longer in the rules, unmark by id, Clear, CRLF files, a file that changes during
  the scan (rescanned, or reported as not scanned), a failing scan (error balloon, highlights kept), highlights
  coming back on reopen, the balloon texts, `dispose()` removing the highlighters, the recursive folder scan with
  its skips, and the settings and color pages.
- `WireFormatTest` checks the request encoding (lone surrogates included), key scrubbing and the CRLF offset mapping.
- `BridgeProcessTest` starts the real `../gateway/ide_bridge.py` with `python3`, the `regex` detector and a
  temporary `MPG_CACHE`. It covers `hello`, a scan that finds `password = hunter2xyz`, *Not a Secret* removing it,
  *Mark as Secret* finding a hostname at every occurrence, `list_rules` returning hints only, unmark by value and
  by id, UTF-16 offsets after an emoji and after lone surrogates, merged spans with their `parts`, `known` values
  from a shadow map, a refused multi-line value, and restart. It is skipped (JUnit `Assume`) when the bridge file
  is missing. Gradle tracks `../gateway/**/*.py` and `../starter/detectors.py` as test inputs, so a Python change
  reruns it.
- `BridgeProcessStubTest` runs small Python stand-ins for the bridge: a mark queued behind a slow scan must not
  time out, a cancelled request must stop the bridge and the next request must get a fresh one, a wrong protocol
  version or an unknown detector must fail with a clear message, and so must a failure while reading the
  settings at start (never a hang). A write stuck on a full pipe, an answer with a bad id and a closed stdout
  must not block timeouts or `dispose()` nor leave a process running, and a `MELLUM_KEY` (inherited or from the
  settings) must be scrubbed from the crash message. The Gradle test task
  sets a fake `MELLUM_KEY` in the test JVM's environment for that last one.

## Limits and troubleshooting

### Limits

- **The allowlist matches exact text.** *Not a Secret* allowlists the exact text of the highlight (each piece of
  a merged one). A detector span with different boundaries, for example the same key with a prefix or a quote
  included in another file, is a different value and stays masked. Use *Not a Secret* on that highlight too.
- **Marked secrets must be at least 4 characters and fit on one line.** Shorter values would mask half the file,
  and the shadow contract forbids masking across a line break. The bridge refuses them, and so does the action.
  *Not a Secret* accepts any non-empty single-line value.
- **Unmark doesn't make a gateway forget a value.** Once a gateway has masked a value, it stays in the vault or
  shadow map, so it is still masked and the IDE then shows it as `known`. Use *Not a Secret* to stop masking it.
- **Chat text versus files.** The live gateway runs the detector on request text (prompts, tool output) under the
  generic name `prompt.txt`. The IDE runs it under the file's real path. The `regex` detector reads some lines
  differently by file type, so the live gateway can mask a value the IDE doesn't highlight. Select the value and
  use *Not a Secret*, which works on any selection.
- **Known values are per gateway.** `known` combines the shadow map (`gateway-acp`) and the live vault
  (`gateway-live`). Each gateway masks every occurrence of the values *it* has learned. So a value only the live
  vault knows is masked by `gateway-live`, and by `gateway-acp` only once its own detector finds it too.
- **Timing.** `gateway-acp` applies a mark at the end of the current turn, when it syncs the shadow copy, and
  `gateway-live` with the next request.
- **The Mellum2 detectors cost time and quota.** They use the team's shared key and rate limit (thinking tokens
  included). `pre_mellum` (the default) only asks about what its rules are unsure of, reuses the project's recorded
  verdicts and caches answers, and allows itself `GATEWAY_BUDGET_S` (default 45 s here) per scan before masking
  the rest. The starter's `mellum` sends every regex and entropy candidate, so a large file can take minutes; its
  budget defaults to 240 s. The default scan timeout (300 s) sits above both. If you raise `GATEWAY_BUDGET_S`, raise
  the timeout too. Or scan with `pre` (no network) and save Mellum2 for the files that matter.
- **Highlights don't follow your typing.** They show the last scan. Rescan after editing.
- **Not verified headlessly.** The tests run without a GUI. These parts have only been seen in tests, not in a
  real IDE window: the popup menu layout, whether a right-click moves the caret, the colors in light and dark
  themes, the gutter icon, the tool window, balloons with the *Open settings* link, the settings dialog, the
  <kbd>Ctrl+Alt+Shift+M</kbd> shortcut (not checked for keymap conflicts), and the plugin installed next to Air.

### Troubleshooting

- **"Co-Co Mellum checkout not found"**: set *Settings → Tools → Co-Co Mellum → Co-Co Mellum checkout*, or start
  the IDE with `COCOMELLUM_HOME` set.
- **"Could not start Python"**: set the full interpreter path, e.g. `/usr/bin/python3`.
- **"detector X failed: …"**: the detector raised an exception. The scan shows nothing rather than a wrong
  "no secrets". For `mellum`, check the key in the settings (`KeyError: 'MELLUM_KEY'` means it isn't set).
- **"The bridge did not answer within N s"**: the detector was too slow (usually `mellum` on a large file). Raise
  the scan timeout above the detector's `GATEWAY_BUDGET_S`.
- **"… speaks bridge protocol N, but this plugin needs 1"**: the checkout and the plugin don't match. Build the
  plugin from the same checkout, or point the settings at a matching one.
- **"Unknown detector …"**: the *Detector* setting names a detector the checkout doesn't have. The message lists
  the ones it has.
- **The gateway doesn't follow a mark**: check that the gateway and the plugin use the same `MPG_CACHE`. The tool
  window shows the rules file path. Also check that the project you opened is the folder Air uses as the agent's
  working directory, because the rules are per project path.
- **Bridge logs**: *Help → Diagnostic Tools → Debug Log Settings*, add `#dev.cocomellum.plugin.bridge.BridgeProcess`.
  The bridge's stderr then goes to `idea.log`, with the Mellum key scrubbed.
