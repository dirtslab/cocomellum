# Co-Co Mellum

### 2nd Place JetBrains Project In HackaTUM

### Thank you so much to the team from JetBrains for the project and support!

A privacy gateway that lets coding agents and cloud LLMs work on your code without seeing your secrets.
It finds passwords, API keys, tokens, private keys, internal hosts and IPs, and personal data, swaps
each one for a placeholder like `<SECRET_1>`, and puts the real values back into whatever comes back,
byte for byte. Detection is hand-written rules plus **Mellum2** (JetBrains' code model) for the cases the
rules can't settle. Nothing else with learned weights is involved, and the Python code uses only the
standard library.

Built for the JetBrains *Mellum2 Privacy Gateway* challenge at HackaTUM 2026. The original task text is in
[`notes/challenge.md`](notes/challenge.md).

```text
                    sanitize                                   restore
 your repo / prompt ─────────▶  <SECRET_1>, <SECRET_2> …  ─────────▶  cloud LLM / coding agent
        ▲                        (mapping kept locally)                       │
        └──────────────── real values put back into answers and edits ◀───────┘
```

## What's in this repository

| Component | Folder | What it is |
|---|---|---|
| **Batch gateway** | [`gateway/`](gateway/) (`gateway.py`, `Dockerfile`, `preprocessing/`, `semantic/`) | `sanitize` / `restore` CLI and Docker image: a repo goes in, a sanitized repo and `mapping.json` come out. This is the scored submission. |
| **Co-Co Mellum** (ACP, shadow copy) | [`gateway/`](gateway/) (`acp_*.py`, `shadow.py`, `sandbox.py`) | An agent for [JetBrains Air](https://air.dev). GitHub Copilot CLI works on a sanitized shadow copy of your repo inside a bubblewrap sandbox; answers are restored for Air and edits are synced back to the real repo at the end of each turn. |
| **Co-Co Mellum Live** (ACP, HTTPS proxy) | [`live-gateway/`](live-gateway/) | The second Air agent. Copilot works on the real repo; a local HTTPS proxy masks every request Copilot sends to its model and restores the streamed answers. Covers prompts, shell output and files outside the repo too. |
| **IntelliJ plugin** | [`ide-plugin/`](ide-plugin/) | Highlights in the editor what the gateways would mask. *Not a Secret* and *Mark as Secret* write per-project rules that both Air agents follow without a restart. |

All four run the same detection code, through [`gateway/detector_registry.py`](gateway/detector_registry.py),
and share per-project state: user rules (`gateway/rules.py`) and Mellum2 verdicts (`gateway/verdicts.py`). A value
you mark in the IDE, or that Mellum2 judged once, is treated the same everywhere.

## How detection works

The default detector is `pre_mellum`: a deterministic first step, then Mellum2 only for what that step is
unsure of.

```text
 files ─▶ step 1: candidates ─▶ docs reader ─▶ group questions ─▶ Mellum2 ─▶ propagate ─▶ spans to mask
          MASK / ASK / DROP      (internal or      (one per value     SECRET / SAFE   (same value,
          with evidence          public hosts?)     or line template)  per question    same placeholder)
```

1. **Step 1, candidates** ([`gateway/preprocessing/`](gateway/preprocessing/)). A tokenizer per language family
   pulls out literals with their keys, config lines, URLs, headers, comments and prose. Rules sort each candidate
   into **MASK** (sure: known token prefixes, PEM keys, URL passwords, `password=` literals), **DROP** (sure not:
   hashes, UUIDs, versions, env var names, placeholders, public hosts, vendor example keys, metadata keys like
   `password_env`) or **ASK**. Along the way it decodes base64, hex, char codes and JWTs, folds split strings
   (`"Bierteu" + "fel66!"`), splits URLs at the last `@`, classifies hosts and IPs, and checks emails, phones,
   IBANs (mod-97) and addresses.
2. **Docs reader** ([`semantic/docs_index.py`](gateway/semantic/docs_index.py)). Reads the repo's own docs for
   statements like "these hosts are not reachable from the internet" or "shop.example.net is our public site",
   and settles ASK hosts and IPs from them. Regexes and word lists, no model.
3. **Grouping** ([`semantic/grouping.py`](gateway/semantic/grouping.py)). The same value in 40 files is one
   question; 500 lines of `PrivateKey=<V>` in one test-vector file are one question. Big clusters are sampled.
4. **Mellum2** ([`semantic/client.py`](gateway/semantic/client.py), [`prompts.py`](gateway/semantic/prompts.py)).
   Batched questions with file path, section, nearby lines, decoded value, step-1 evidence and doc snippets.
   The client paces itself to the key's per-minute limits (read from `x-ratelimit-*` headers), backs off on 429,
   and stops at a time budget.
5. **Fail closed.** No answer (error, timeout, budget used up, no key) means MASK. IPs and personal data are
   not asked by default (`MELLUM_SKIP_KINDS`): on dev, Mellum2's SAFE answers for them were mostly leaks.
6. **Propagation.** A confirmed value is masked at every occurrence in the repo.

Without `MELLUM_KEY`, step 4 is skipped and every ASK candidate the docs reader didn't settle is masked (close
to the offline detector `pre`, which masks MASK and ASK).

### Results on the dev set

Measured on `bench/dev` with the organizers' scorer (`organizers/score.py`); details and history in
[`notes/preprocessing.md`](notes/preprocessing.md) and [`notes/starter-baseline.md`](notes/starter-baseline.md).

| Detector | Repos | Score |
|---|---|---|
| starter `regex` (baseline) | all 236 | 30.57 |
| `pre_mellum`, live with Mellum2 | holdout 11–20 (not tuned on) | 89.76 (recall 0.83, decoy precision 0.97) |
| `pre_mellum`, live with Mellum2 | holdout 21–30 (fresh) | 86.62; 88.20 on replay after the fixes that run found |

The hidden evaluation set uses different disguises than dev, so treat these as indicative.

## Quick start: the batch gateway

Python 3 and the standard library are enough (the image uses Python 3.12).

```bash
cp .env.example .env                  # put your Mellum2 key there; .env is git-ignored
set -a; source .env; set +a           # exports MELLUM_KEY

python3 gateway/gateway.py sanitize --in my-repo/ --out sanitized/ --map mapping.json
python3 gateway/gateway.py restore  --in sanitized/ --out restored/ --map mapping.json
diff -r my-repo/ restored/            # identical
```

`--detector` goes before the subcommand (`gateway.py --detector pre sanitize ...`). Choices: `pre_mellum`
(default), `pre`, `pre_strict`, and the starter's `regex`, `entropy`, `mellum`, `noop`.

What the output guarantees:

- every input file is in the output under the same path, with the same number of lines
- only the value is replaced, not its key or quotes, so `.py`, `.json`, `.toml`, `.yaml` and `.js` still parse
- one value, one placeholder, across the whole repo; `mapping.json` maps `<SECRET_N>` to the real value
- `restore(sanitize(repo))` gives back the original bytes; `restore` needs no network, only `mapping.json`

### Docker

```bash
docker build -t cocomellum gateway/
docker run --rm -e MELLUM_KEY -v "$PWD/my-repo:/in:ro" -v "$PWD/out:/out" -v "$PWD/map:/map" \
  cocomellum sanitize --in /in --out /out --map /map/mapping.json
```

The image runs `gateway.py --detector pre_mellum`. It reads `MELLUM_KEY` (and `MELLUM_URL`, if set) from the
environment and honours `HTTPS_PROXY`; no key is baked in.

## Quick start: Co-Co Mellum in JetBrains Air

Requirements: Linux with `bwrap` (bubblewrap), Python 3, and GitHub Copilot CLI logged in through
`gh auth login` or `COPILOT_GITHUB_TOKEN`. The live gateway also needs `openssl` and `libzstd` (or the `zstd`
CLI).

1. Give Copilot CLI a stable path. Air's "GitHub Copilot" registry agent already installed it:
   ```bash
   ln -sf ~/.cache/JetBrains/IntelliJIdea2026.3/acp-agents/github-copilot/<version>/node_modules/@github/copilot-linux-x64/copilot \
     ~/.local/bin/copilot-acp
   ```
   Or set `COPILOT_ACP` to the binary.
2. Register one or both agents in `~/.jetbrains/acp.json`, then restart the IDE:
   ```bash
   bin/install-air                                   # "Co-Co Mellum"      → bin/gateway-acp  (shadow copy)
   bin/install-air "Co-Co Mellum Live" gateway-live  # "Co-Co Mellum Live" → bin/gateway-live (HTTPS proxy)
   ```
3. Add `"env": {"MELLUM_KEY": "..."}` to the entry in your local `~/.jetbrains/acp.json` (never commit it).
   Without a key, everything the rules are unsure of is masked.
4. Pick the agent in Air's agent selector and chat as usual.

Try it without the IDE, the way Air drives it:

```bash
python3 gateway/acp_smoke.py --cwd /path/to/repo --prompt "Run exactly this shell command: cat .env" -- bin/gateway-acp
```

| | Co-Co Mellum (`bin/gateway-acp`) | Co-Co Mellum Live (`bin/gateway-live`) |
|---|---|---|
| Intercepts | ACP messages between Air and Copilot | HTTPS between Copilot and its model API |
| Copilot works on | a sanitized copy of the repo | the real repo |
| Edits reach the repo | synced from the copy at turn end | directly, Copilot writes them |
| Protects | repo files and your prompt | everything the model sees: files, prompts, shell output, `env`, MCP results |
| Details | [`notes/air-integration-checklist.md`](notes/air-integration-checklist.md) | [`live-gateway/README.md`](live-gateway/README.md) |

Both agents fail closed: a message or request they cannot mask is refused, not forwarded. Their state (shadow
copies, mappings, vaults, rules, verdicts, logs) lives in `~/.cache/mpg` (or `$MPG_CACHE`), outside the repo,
with private file modes. The traffic logs hold real values and never leave the machine.

## Quick start: the IntelliJ plugin

Needs JDK 25 and a local IntelliJ IDEA 2026.3 (build 263 or newer).

```bash
cd ide-plugin
./gradlew buildPlugin     # → build/distributions/cocomellum-intellij-0.1.0.zip
```

Install it with *Settings → Plugins → ⚙ → Install Plugin from Disk…*, open a file and press
<kbd>Ctrl+Alt+Shift+M</kbd>. The plugin runs `gateway/ide_bridge.py` from this checkout, so it needs Python 3 and
finds the checkout when the project is inside it or `COCOMELLUM_HOME` points to it. See
[`ide-plugin/README.md`](ide-plugin/README.md).

## Configuration

| Variable | Default | Used by | Effect |
|---|---|---|---|
| `MELLUM_KEY` | none | all | Mellum2 key. Never logged; scrubbed from the agent's environment |
| `MELLUM_URL` | `https://tum-hackathon-api.labs.jb.gg` | all | OpenAI-compatible endpoint |
| `MELLUM_MODEL` | `JetBrains/Mellum2.1-12B-A2.5B-Thinking` | all | model name |
| `GATEWAY_BUDGET_S` | `200` (batch), `45` (Air agents, IDE) | `pre_mellum` | seconds per repo for the whole detector, Mellum2 included |
| `MELLUM_THREADS` | `2` | `pre_mellum` | requests in flight |
| `MELLUM_BATCH` | `12` | `pre_mellum` | questions per request |
| `MELLUM_RPM`, `MELLUM_TPM` | `10`, `50000` | `pre_mellum` | starting rate limits until the server's headers arrive |
| `MELLUM_SKIP_KINDS` | `ip,personal` | `pre_mellum` | question kinds that are masked without asking; empty asks everything |
| `MELLUM_CACHE` | none (batch), `$MPG_CACHE/mellum-answers` (Air, IDE) | `pre_mellum` | answer cache by prompt hash |
| `MELLUM_LOG` | none | `pre_mellum` | directory for `<repo>.mellum.json`: every question and verdict |
| `PRE_DUMP` | none | step 1 | directory for `<repo>.candidates.json` with every candidate and its evidence |
| `MPG_DETECTOR` | `pre_mellum` | Air agents, IDE bridge | any name in `gateway/detector_registry.py` |
| `MPG_CACHE` | `~/.cache/mpg` | Air agents, IDE bridge | state directory |
| `MPG_SANDBOX` | `1` | Air agents | `0` runs Copilot without bubblewrap, with a warning |
| `MPG_SANDBOX_RO`, `MPG_SANDBOX_RW` | none | Air agents | extra `:`-separated paths visible to the sandbox |

The Air agents have more settings (logging, telemetry, allow-all): see
[`notes/air-integration-checklist.md`](notes/air-integration-checklist.md) and the settings table in
[`live-gateway/README.md`](live-gateway/README.md).

## Evaluating

The dev data (`bench/dev/`, about 240 labelled repos) comes with the challenge kit and is git-ignored here.
`organizers/score.py` is the organizers' scorer.

```bash
# offline, no key: full dev set, per-repo report
python3 organizers/score.py --bench bench/dev --jobs 8 \
  --gateway "python3 gateway/gateway.py --detector pre" --report results/pre.json

# fixed tune / holdout split (holdout = repo id as hex % 3 == 0), offline
python3 tools/eval.py --detector pre --split holdout

# with Mellum2 on a few repos (spends tokens; answers cached in results/)
python3 tools/mellum_eval.py --repos 3 --split holdout

# the Docker image; by default the container gets no network, so Mellum2 calls fail and are masked
docker build -t cocomellum gateway/
python3 organizers/score.py --bench bench/dev --jobs 8 --gateway "organizers/docker_gateway.sh cocomellum"
```

Analysis tools in [`tools/`](tools/) (not part of the image):

| Tool | Question it answers |
|---|---|
| `rule_stats.py` | which step-1 rule finds secrets, and which damages decoys |
| `missed.py` | which secrets step 1 never makes a candidate (gaps Mellum2 can't fix) |
| `attribution.py`, `blame.py` | whether a miss or an over-mask came from step 1, the docs reader or Mellum2 (replays cached answers, no tokens) |
| `mellum_probe.py` | one request: your key's limits, latency and token usage |
| `docker_gateway_local.sh` | `organizers/docker_gateway.sh`, but the container runs as your user |

## Tests

All offline: no key, no network, no Copilot. Every Python test uses a temporary `MPG_CACHE`.

```bash
MPG_DETECTOR=regex python3 -m unittest discover -s gateway -p 'test_*.py'
MPG_DETECTOR=regex python3 -m unittest discover -s live-gateway -p 'test_*.py'
(cd ide-plugin && ./gradlew buildPlugin test verifyPluginStructure --console=plain)   # JDK 25 + IntelliJ 2026.3
```

## Repository layout

```text
gateway/            batch gateway (gateway.py, Dockerfile, preprocessing/, semantic/) and the
                    Co-Co Mellum ACP agent (acp_proxy.py, acp_gateway.py, shadow.py, sandbox.py),
                    shared code (detector_registry.py, rules.py, verdicts.py, ide_bridge.py), tests
live-gateway/       Co-Co Mellum Live: ACP side, HTTPS proxy, vault, stream restore, sandbox, model-view
ide-plugin/         IntelliJ plugin (Kotlin, Gradle)
bin/                launchers: gateway-acp, gateway-live, install-air, cocomellum-bridge, model-view
air/acp.json        example ~/.jetbrains/acp.json entry
starter/            the organizers' reference gateway, kept unchanged as a baseline
organizers/         the organizers' scorer and Docker runner (unchanged)
tools/              evaluation and analysis scripts
notes/              design notes, findings and checklists (index below)
results/            local score reports (git-ignored)
```

## Limitations and known weaknesses

The hidden-set evaluation highlights several areas where the current implementation could be improved:

- **Detection recall:** The system achieved a recall of 0.672, indicating that a significant proportion of sensitive values remained undetected. The reliance on candidate extraction and predefined detection patterns creates a bottleneck: values that are not identified during preprocessing may never reach the semantic classification stage.

- **Generalisation to unseen disguises:** Although the combination of deterministic rules and semantic classification handles a range of sensitive information, unfamiliar encodings, obfuscation techniques and unconventional representations remain challenging. Detection performance can therefore vary considerably depending on how information is presented.

- **Precision-recall trade-off:** The system achieved a precision of 0.905, suggesting that its detection strategy is relatively conservative. While this helps avoid masking legitimate information, it can also contribute to missed detections. Improving recall without significantly increasing false positives remains a central challenge.

- **Dependence on semantic inference:** Classification relies partly on an external inference service. Latency, API availability and rate limits can affect the processing pipeline and introduce additional operational constraints.

- **Context-dependent decisions:** Determining whether infrastructure metadata, hostnames or other potentially sensitive values should be masked often requires contextual information. Repository documentation can help resolve ambiguity, but incomplete or outdated documentation limits the reliability of these decisions.

- **Evaluation coverage:** The hidden-set results provide a useful indication of real-world robustness, but performance across different programming languages, repository structures and previously unseen secret formats still requires broader evaluation.

## Future work

The evaluation results suggest that future development should prioritise improving detection coverage while preserving the system's strong precision and integrity guarantees.

- **Improving candidate extraction:** Expand deterministic detection beyond conventional patterns to cover alternative encodings, obfuscated values, multiline secrets and less common credential formats. Improving this initial stage is particularly important because candidates missed during preprocessing cannot be recovered by subsequent semantic classification.

- **Context-aware detection:** Incorporate additional repository context into classification, including variable names, surrounding code, configuration files and documentation. This could help identify sensitive values that cannot be classified reliably in isolation.

- **Adaptive classification:** Introduce confidence-based classification and escalation mechanisms that use semantic inference selectively. Ambiguous candidates could receive additional analysis, while clearly identifiable values could be handled deterministically. This could improve recall without unnecessarily increasing false positives or inference costs.

- **Improving generalisation:** Develop a more diverse evaluation dataset containing previously unseen disguises, encoding schemes and adversarial examples. Use these cases to identify systematic detection gaps and guide improvements to the detector registry.

- **Stronger integration and monitoring:** Extend support to additional coding agents and development environments, while introducing more detailed audit logs and explanations for masking decisions. This would make the system easier to debug, maintain and integrate into existing development workflows.

- **Continuous evaluation:** Establish regression benchmarks that separately track recall, precision, integrity and latency. This would help ensure that improvements in detection coverage do not compromise the privacy guarantees already achieved.

## Further reading

| Document | Contents |
|---|---|
| [`notes/preprocessing.md`](notes/preprocessing.md) | detector design (steps 1 and 2), scorer facts, examples, scores over time |
| [`notes/air-integration-checklist.md`](notes/air-integration-checklist.md) | Co-Co Mellum (shadow copy): setup, protocol findings, security fixes, status |
| [`live-gateway/README.md`](live-gateway/README.md) | Co-Co Mellum Live: how one turn flows, safety properties, settings |
| [`notes/live-gateway.md`](notes/live-gateway.md) | Co-Co Mellum Live: captured Copilot wire format, design, known limits |
| [`ide-plugin/README.md`](ide-plugin/README.md), [`notes/ide-plugin.md`](notes/ide-plugin.md) | the IntelliJ plugin and its bridge protocol |
| [`notes/starter-baseline.md`](notes/starter-baseline.md) | scores and weak spots of the unmodified starter |
| [`notes/challenge.md`](notes/challenge.md) | the original challenge text: rules, scoring, submission |
| [`notes/llm-api-proxy-plan.md`](notes/llm-api-proxy-plan.md) | an unbuilt plan for an OpenAI-compatible proxy, superseded by `live-gateway/` |
| [`AGENTS.md`](AGENTS.md) | rules and commands for coding agents working on this repo |

## License and data

Code and labels: [`LICENSE`](LICENSE). Most dev repositories are built from
[Samsung CredData](https://github.com/Samsung/CredData); each source file keeps its original project's license.
See [`NOTICE.md`](NOTICE.md).
