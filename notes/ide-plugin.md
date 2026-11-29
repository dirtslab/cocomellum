# Co-Co Mellum IntelliJ plugin: plan and checklist

Goal: an IntelliJ plugin that works with the Co-Co Mellum gateway (the same IDE that runs Air,
IntelliJ IDEA 2026.3, build 263.7307.353 on this machine):

1. **Highlight secrets on demand**: an action scans the current file (or files picked in the Project view)
   with the gateway's detector and highlights every span the gateway would mask.
2. **"Not a secret"**: right-click a highlight → *Co-Co Mellum: Not a Secret*. The value is allowlisted.
3. **"This is a secret"**: select text → right-click → *Co-Co Mellum: Mark as Secret*. The value is added.

These are not just cosmetic. The marks go into a per-project **rules file**. Both gateways (`gateway-acp`
shadow copy, `gateway-live` MITM) read the same file, so a value you mark in the editor is masked, or left
alone, without a restart: `gateway-live` applies it to the next request, `gateway-acp` at the end of the current
turn (when it syncs the shadow copy). The IDE highlight and the gateway mask must always agree.

The plugin lives in [`ide-plugin/`](../ide-plugin/). The Python side lives next to the gateways in
`gateway/`. Status (2026-11-29): built and tested headlessly, not yet tried by hand in the IDE next to Air.
How to install and use it, and how it works in detail: [`ide-plugin/README.md`](../ide-plugin/README.md).

## Architecture

```text
IntelliJ editor ──actions──▶ plugin (Kotlin)
                               │ JSON lines over stdio (one long-lived child process)
                               ▼
                         gateway/ide_bridge.py ──▶ detectors.REGISTRY[MPG_DETECTOR]   (teammate's detector, black box)
                               │                └─▶ gateway/rules.py  (apply allowlist + user secrets to the spans)
                               ▼
                 $MPG_CACHE/rules/<project>-<hash>.json   (0600, outside the repo)
                               ▲                     ▲
                    gateway/shadow.py        live-gateway/live_vault.py   (same rules.py, reloaded on change)
```

### Decisions

- **Bridge = a long-lived Python child process speaking JSON lines on stdio.** It reuses the real detector
  and the real rules code, so there's no second implementation in Kotlin that could drift. One process is
  started lazily per IDE and restarted if it crashes. That avoids paying Python startup and imports on
  every scan, and keeps the detector's caches warm. A local HTTP daemon would only add ports and auth.
- **Marks are by value, not by location.** That fits the gateway rule "one value, one placeholder
  everywhere". Marking `db-internal.corp` as a secret masks it in every file. Marking a value as not a
  secret unmasks it everywhere.
- **The user can override anything** (user decision). *Not a Secret* works on every span, from every source,
  hard-coded token formats (AWS, GitHub, Stripe, …) included, with no confirmation dialog. The planned
  "are you sure?" for known token formats was dropped.
- **The rules file sits outside the repo**, in `$MPG_CACHE/rules/<name>-<sha256(realpath)[:10]>.json`,
  mode 0600, dir 0700. It's keyed by project path the same way as `shadow.Workspace`'s tag. User-marked
  secrets are stored as raw values, which the gateway needs to match them. The vault already stores raw
  values at the same protection level. Keeping the file out of the repo means it can never be committed.
  Allowlist entries are stored as `sha256(value)` plus a short hint (`abc…, 24 chars`) so the file
  doesn't keep false-positive values in plain text.
- **The rules wrap the detector and never modify it.** `starter/detectors.py` (and the teammate's
  detector) stays untouched.
- **Offsets**: Python counts code points, IntelliJ counts UTF-16 units. The bridge converts to UTF-16
  before replying. Without that, every highlight after an emoji or other astral character lands in the
  wrong place.
- **Highlights**: on-demand `RangeHighlighter`s on the document's markup model
  (`DocumentMarkupModel.forDocument(doc, project, true)`), not an `ExternalAnnotator`. An annotator re-runs on
  every keystroke, and with the `mellum` detector that would burn the shared key's quota. Range highlighters
  move with edits for free, and on the document model they show in every editor of the file.
- **The Mellum key** comes from the plugin settings, stored in IntelliJ `PasswordSafe`. It's passed to the
  bridge only as `MELLUM_KEY` in the child's environment. It's never written to settings XML, logs or
  notifications.

### Bridge protocol (v1)

One JSON object per line, request → response matched by `id`. stderr is for logs only.

```jsonc
→ {"id":1,"op":"hello"}
← {"id":1,"ok":true,"protocol":1,"detector":"regex","detectors":["entropy","mellum","noop","regex"]}
   // the plugin sends hello first to every new bridge: another protocol or an unknown detector stops it

→ {"id":2,"op":"scan","project":"/abs/project","path":"config/app.yaml","text":"…document text…"}
← {"id":2,"ok":true,"spans":[{"start":31,"end":41,"source":"detector"},{"start":80,"end":96,"source":"user"}],"rules_path":"…"}
   // UTF-16 offsets into "text"; allowlisted values already removed; source = detector | user | known
   // a merged span (overlapping/touching pieces) also lists "parts":[{"start","end","source"},…]:
   // Not a Secret allowlists every part, Unmark removes the user parts (the union text matches no rule)

→ {"id":3,"op":"mark_secret","project":"/abs/project","value":"db-internal.corp"}
→ {"id":4,"op":"mark_not_secret","project":"/abs/project","value":"AKIAEXAMPLEEXAMPLE00"}
→ {"id":5,"op":"unmark","project":"/abs/project","value":"…"}            // removes it from either list
→ {"id":6,"op":"list_rules","project":"/abs/project"}
← {"id":6,"ok":true,"rules_path":"…","secrets":[{"id":"<sha256>","hint":"db-…, 16 chars"}],"not_secrets":[{"id":"<sha256>","hint":"AKI…, 20 chars"}]}
   // ids are sha256 of the value (unmark accepts "sha256": id); raw values never leave the bridge

← {"id":n,"ok":false,"error":"the value spans several lines; a secret must fit on one line"}   // any failure
```

The plugin sends the document text, not the file on disk. Highlights then match what's on screen, unsaved
edits included. IntelliJ normalizes the document to `\n`, but the gateways scan the bytes (`\r\n` kept), and
the detector can treat the two differently (a CRLF PEM body). So the plugin puts the file's own line separator
back (`FileDocumentManager.getLineSeparator`, `scan/WireText.kt`) and maps the returned offsets to the document.

### Rules semantics (`gateway/rules.py`, shared by bridge and both gateways)

`apply(text, spans, rules) -> spans`:
1. Drop every detector span whose exact text is allowlisted (matched by sha256).
2. Add every occurrence of every user secret (longest first; overlaps merged by union, like `_merge`).
3. User secret beats allowlist if both match: fail closed.

Constraints, enforced in `mark_secret` (the plugin checks first and shows a message):
- No multi-line values. The shadow contract forbids masking a span that contains `\n`.
- Minimum length 4. `live_vault` ignores known values shorter than that, and short ones would mask
  half the file.
- A value that contains a placeholder (`<SECRET_\d+>`, `<GATEWAY_SECRET>`) is refused.

`mark_not_secret` has no such restriction: any non-empty value can be allowlisted.

The gateways use it like this:
- `shadow.Workspace.build()`: the detector spans are cut per line (`rules.split_lines`, as the bridge does),
  then `rules.apply` runs per file. Every value masked anywhere (this build and the mapping, minus
  allowlisted ones) is then masked at every occurrence, like the live vault. That is what the bridge shows
  as `known`.
- `shadow.Workspace.sync()` (end of turn) re-applies changed rules to the copy. New user secrets are masked;
  a value taken off the allowlist is masked again (the detector reruns on the copy, and mapping values are
  matched); placeholders of newly allowlisted values are unmasked. Files in a sync conflict get the same
  treatment but keep their snapshot, so the conflict is still reported.
- `live_vault`: `_sync_rules()` (at vault open and at the start of `mask_text`, `learn_*`, `scan_repo`)
  adds the user secrets to the vault with `add_values`, so the known-value pattern masks them everywhere.
  Detector spans are filtered against the allowlist in `_learn`, after the detector cache (it doesn't call
  `rules.apply`, which would also merge spans). Allowlisted values are never learned. If one is already in the vault, it stops being matched as a known
  value, but its placeholder stays in the map so earlier `<SECRET_N>` still restore. A vault value whose
  JSON-unescaped form is allowlisted (`a\"b` for `a"b`) counts as allowlisted too.
- The live gateway runs the detector on request text as `prompt.txt`, not under the file's path. It can
  mask a value the IDE doesn't highlight, so *Not a Secret* also works on a plain selection.
- Both reload the rules file when its mtime, size or inode changes (one `stat` per request or sync), so a
  mark in the IDE takes effect in a running Air session without a restart: `gateway-live` at the next request,
  `gateway-acp` at the end of the current turn.
- No rules file: no user rules. The Docker image built from `starter/` isn't affected, and neither is the
  score. Note that `shadow.build` now masks known values at every occurrence and splits multi-line detector
  spans per line even without a rules file (gateway-acp only).

## Plugin UI

| Feature | IntelliJ API | Where |
|---|---|---|
| *Scan File for Secrets* | `AnAction` + `Task.Backgroundable` (cancellable, progress) | Tools menu, editor popup, shortcut |
| *Scan for Secrets* | same, iterates `VIRTUAL_FILE_ARRAY` | Project view popup |
| *Clear Secret Highlights* | `AnAction` | Tools menu, editor popup |
| Highlight | `DocumentMarkupModel` + `addRangeHighlighter`, `TextAttributesKey` `COCOMELLUM_SECRET` (detector, known) and `COCOMELLUM_USER_SECRET`, error-stripe mark, gutter icon with tooltip ("Secret — Co-Co Mellum masks this before it reaches the model. Right-click → Not a Secret") | editor |
| *Not a Secret* | `AnAction`; `update()` shows it when the caret / right-click offset is on one of our highlighters (any source, no confirmation), or on a single-line selection. A selection that only touches a highlight (caret on its edge) wins over it | editor popup (also as an `IntentionAction` for Alt+Enter) |
| *Mark as Secret* | `AnAction`; enabled for a non-blank single-line selection of ≥ 4 chars without a placeholder, else disabled with the reason as description | editor popup |
| *Unmark* | `AnAction` on a user-marked highlight | editor popup |
| Rules list | tool window listing hints, with Remove and Refresh buttons and the rules file path | *Co-Co Mellum* tool window (right) |
| Settings | `Configurable`: Python path (default `python3`), gateway checkout path (default `$COCOMELLUM_HOME`, else found above the project), detector, Mellum key (`PasswordSafe`), `MPG_CACHE` override, scan timeout | Settings → Tools → Co-Co Mellum |
| Colors | `ColorSettingsPage` for both attribute keys | Settings → Editor → Color Scheme |
| Feedback | `NotificationGroup` "Co-Co Mellum" balloon: "app.yaml: 4 secrets (1 marked by you, 1 known from other files)"; files that were not scanned are named as such; errors with *Open settings* | |

State: a project service `SecretHighlightService` keeps the highlighters per document, plus a snapshot per
file (text + spans). A `FileEditorManagerListener` re-applies the snapshot when a file whose document was
unloaded is reopened (only if the text still matches). A `DocumentListener` drops a highlight once the text
inside it changes, because the value it stood for is gone. Marking or unmarking re-scans every file that has
highlights (open or not) plus the current one, so all occurrences update at once.

## Checklist

### 0. Toolchain and scaffold
- [x] JDK 25 (`jvmToolchain(25)`): the IDE (2026.3) runs on JBR 25, so build against 25, not 21. Used the
      bundled JBR at first (no sudo for the agent); `openjdk-25-jdk` is now installed system-wide
      (2026-11-29), so plain `./gradlew` works. The JBR (`JAVA_HOME=<Toolbox>/apps/intellij-idea/jbr`) is the fallback.
- [x] No system Gradle (Debian's package is 4.4.1, far too old). `ide-plugin/` has the Gradle wrapper 9.9.1,
      Kotlin 2.4.10 and the IntelliJ Platform Gradle Plugin 2.20.1.
- [x] Target the installed IDE: `intellijPlatform { local(localIde) }` (property in `gradle.properties`,
      overridable with `-PlocalIde=`), so there's no multi-GB download and it's the same build as Air.
      `sinceBuild = "263"`.
- [ ] `./gradlew runIde` opens a sandbox IDE with the plugin. Not run yet (needs a display). Check that
      Air's agent selector still sees `~/.jetbrains/acp.json` there.
- [x] `ide-plugin/.gitignore`: `build/`, `.gradle/`, `.intellijPlatform/`, `.kotlin/` (plus `.idea/`, `*.iml`).

### 1. Python side (`gateway/`)
- [x] `gateway/rules.py`: load and save (0600, atomic, reuse `write_private`), `apply()`,
      validation, mtime reload, project tag same as `shadow.Workspace`.
- [x] `gateway/ide_bridge.py`: JSON-lines loop, ops `hello`/`scan`/`mark_secret`/`mark_not_secret`/
      `unmark`/`list_rules`, UTF-16 offsets, one bad request answers `ok:false` and never kills the loop.
      Detector from `MPG_DETECTOR`.
- [x] `bin/cocomellum-bridge` launcher for trying the protocol by hand from a shell. The plugin doesn't use it:
      it runs `<python> -u <checkout>/gateway/ide_bridge.py` itself.
- [x] Wire `rules.apply` into `shadow.py` (build and sync) and `live_vault.py` (detector spans, scan,
      known-value matching). Details: `air-integration-checklist.md` (step 5 findings) and
      `live-gateway.md` ("User rules").
- [x] Tests (`gateway/test_rules.py`, `gateway/test_ide_bridge.py`): allowlist drops spans, user secret
      masked in every file, user beats allowlist, multi-line, short and placeholder values refused, emoji
      before a span gives the right UTF-16 offsets, CRLF input, file mode 0600, the bridge survives garbage
      input, missing rules file is a no-op.
- [x] Regression: a marked value is masked in the shadow copy and in a live request body. An allowlisted
      value is sent as is. The existing test suites still pass (`gateway/test_shadow_rules.py`,
      `live-gateway/test_live_rules.py`). Run them with
      `MPG_DETECTOR=regex python3 -m unittest discover -s gateway -p 'test_*.py'` and
      `MPG_DETECTOR=regex python3 -m unittest discover -s live-gateway -p 'test_*.py'`.

### 2. Plugin core (Kotlin)
Done 2026-11-29. Usage, settings, architecture and code map: [`ide-plugin/README.md`](../ide-plugin/README.md).
- [x] `BridgeProcess`: lazy start, `GeneralCommandLine` with the env (`MELLUM_KEY` from `PasswordSafe`,
      `MPG_DETECTOR`, `MPG_CACHE`), `hello` handshake on every new process (protocol version, detector name),
      request/response by `id`. Requests are sent one at a time (the bridge handles them one at a time), and
      a request's timeout starts when it is sent, so a mark queued behind a long scan never times out; a
      timed-out bridge is killed, and so is one working on a cancelled request. Restart on crash, kill on
      dispose, stderr to `Logger.debug` with the key scrubbed (the settings key, or one inherited from the
      IDE). Requests escape every non-ASCII char as `\uXXXX` so lone surrogates survive and the UTF-16
      offsets line up. Owned by the app service `ScannerProvider`, which tests override with a fake.
- [x] Settings `Configurable` (UI DSL v2) + `PersistentStateComponent` (no secrets in it; key in PasswordSafe).
      Checkout: setting, else `$COCOMELLUM_HOME`, else found at or above an open project.
- [x] `SecretHighlightService` (project): highlighters on `DocumentMarkupModel` (every editor of the
      document, survive editor reopen), `SecretInfo` (value + source) in user data, snapshot per file so
      highlights come back if the document was unloaded, edit inside a highlight drops it.
- [x] Text attribute keys (`COCOMELLUM_SECRET`, `COCOMELLUM_USER_SECRET`) with colors for the bundled schemes
      (Default, Light, Classic Light, Darcula, Dark, Islands Dark, Darcula Contrast) and fallback colors for any
      other scheme (`SecretColors.fallback`), `ColorSettingsPage`, gutter icon (first highlight per line),
      tooltip, error-stripe mark.

### 3. Actions and `plugin.xml`
- [x] *Scan File for Secrets* (editor popup, Tools menu, <kbd>Ctrl+Alt+Shift+M</kbd>) and *Scan for
      Secrets* (Project view, folders recursively, skips VCS/dependency/build dirs, binaries, > 5 MB).
- [x] *Clear Secret Highlights* (whole project).
- [x] *Not a Secret*: visible on a highlight (each part of a merged one is allowlisted) or a single-line
      selection. Calls `mark_not_secret`, then rescans every file with highlights. Decision: allowed for
      any span, token formats included, **no confirmation**.
- [x] *Mark as Secret*: selection only, single line, ≥ 4 chars, not blank, no placeholder; disabled with
      the reason in the description otherwise. Calls `mark_secret`, then rescans.
- [x] *Unmark* on user-marked highlights (the user parts of a merged one; a balloon says when nothing was
      removed). Intention (Alt+Enter) versions of *Not a Secret* and *Unmark*.
- [~] Right-click: an `EditorMouseListener` records the click offset; popup actions use it (≤ 10 s old),
      everything else the caret. Not yet checked by hand whether the editor moves the caret anyway.

### 4. Rules view and feedback
- [x] Tool window *Co-Co Mellum* (right): "Marked as secret" / "Not a secret" (hints only), Remove,
      Refresh, rules file path. Refreshes after every rule change (`RulesListener` topic).
- [x] Notification after a scan ("app.yaml: 4 secrets (1 marked by you, 1 known from other files)").
      Errors (bridge missing, Python not found, detector error, timeout) as a balloon with *Open settings*.

### 5. Tests and demo
- [x] `BasePlatformTestCase` with the fake scanner (`SecretHighlightTest`, `ScanSelectedFilesTest`,
      `SettingsTest`) + `WireFormatTest` (plain JUnit) + `BridgeProcessTest` against the real bridge (skipped
      without it) + `BridgeProcessStubTest` (mark behind a slow scan, cancel, bad handshake, stuck write, bad
      answer id, closed stdout, key scrubbing: no hang, no leaked process). Run them with
      `cd ide-plugin && ./gradlew test --console=plain` (results in `build/test-results/test/`);
      `verifyPluginStructure` and `verifyPlugin` (local IDE 263) were clean on 2026-11-29.
- [~] `./gradlew buildPlugin` → `build/distributions/cocomellum-intellij-0.1.0.zip`. Not yet installed in
      the real IDE next to Air.
- [ ] Demo script: open the demo repo → scan `config/app.yaml` → right-click a false positive → *Not a
      Secret* (highlight gone) → select an internal hostname the detector missed → *Mark as Secret*
      (highlighted in every file) → ask the Co-Co Mellum agent in Air to read the file → the saved request
      bodies (`logs/live-bodies/`) show `<SECRET_N>` for the marked hostname and the plain value for the
      allowlisted one.
- [x] Update this checklist and `live-gateway.md` / `air-integration-checklist.md` with the rules hook
      (section "User rules from the IDE plugin" in both). User docs: `ide-plugin/README.md`.
- [x] 2026-11-29: the teammate's detectors. The bridge loads `gateway/detector_registry.py` (starter + `pre`,
      `pre_strict`, `pre_mellum`); plugin default detector `pre_mellum` (Mellum key field now applies to it). A scan
      is one file, so `pre_mellum` here lacks the repo-wide context (docs, propagation) the gateways have.
      Mellum2 answers are cached in `$MPG_CACHE/mellum-answers`, so rescanning an unchanged file is free.
      `test_ide_bridge.TestPreMellum` runs it through the real bridge (no key).
- [x] 2026-11-29: shared verdict file `$MPG_CACHE/verdicts/<project tag>.json` (`gateway/verdicts.py`). An IDE scan
      reads it before asking Mellum2 and records its answers; the gateways do the same, so a highlight matches what
      Copilot sees. First verdict wins, docs verdicts outrank Mellum2's, no answer is never recorded. Delete the
      file to have everything asked again.

### Stretch
- [ ] *Ask Mellum2 about this span* (one candidate, cheap) showing its verdict in the tooltip. This is
      Mellum2 usage the jury can see.
- [ ] Scan the whole project in the background with a results tool window, grouped by file.
- [ ] Warning before an Air prompt when the prompt text contains a highlighted or marked value (from the
      challenge notes).
- [ ] Global allowlist shared by all projects (`$MPG_CACHE/rules/_global.json`).

## Decided questions
- *Not a Secret* is allowed for every span, hard-coded token formats (AWS, GitHub, Stripe…) included, with
  no confirmation: the user can override anything for now.
- The plugin does not install or register the Air agent; `bin/install-air` stays the way to do that.
