# Mellum2 Privacy Gateway: notes for coding agents

The task is in `notes/challenge.md` (the organizers' original text, moved out of the README); it is the
source of truth on rules and scoring, read it before changing code. `README.md` describes the project as
built. This file repeats the rules an agent breaks most easily, adds practical facts, and lists the commands
for the dev loop. If this file and `notes/challenge.md` disagree, `notes/challenge.md` wins.

## Hard rules (breaking them disqualifies the team or zeroes the score)

- **The gateway may call only Mellum2.** No other LLMs, no trained models of any kind: no embeddings,
  no NER (spaCy and the like), nothing with learned weights, also nothing you train yourself.
  Coding agents (you) are fine for *writing* the gateway; the gateway must not call them at runtime.
- **No off-the-shelf secret scanners**, neither as a dependency nor vendored: CredSweeper,
  detect-secrets, gitleaks, trufflehog, semgrep secrets rules, Presidio and the like. Do not install
  them and do not copy their rule files. Hand-written regexes, entropy, parsers, decoders, allow/deny
  lists and thresholds you chose yourself are fine. The organizers read every Dockerfile and dependency list.
- **Never hard-code the key.** Read it from `MELLUM_KEY` and the URL from `MELLUM_URL` if set. Scoring
  runs the image with the organizers' key and `HTTPS_PROXY`, so a baked-in key does not work anyway.
  Never write the key into code, Dockerfile, logs, commits or chat. `.env` is git-ignored; keep it that way.
- **Do not fit to dev values.** The hidden set has fresh secret values and *different* disguises,
  phrasings and file layouts. Never copy values, file names or repo ids from `bench/dev/*.labels.json`
  into the detector. Use the labels to find *classes* of misses, then fix the class.

## Where things live

The challenge kit (from the organizers):

- `notes/challenge.md`: the challenge text (formerly the root `README.md`). Do not edit it.
- `starter/`: the reference gateway (`gateway.py` with the `sanitize`/`restore` CLI, `detectors.py`, `Dockerfile`).
  Keep it unchanged as the baseline for comparison. The Dockerfile path is part of the submission and the build
  context is its directory.
- `organizers/score.py`: the scorer used for the final run, and `organizers/docker_gateway.sh`, which runs an
  image as the gateway. Do not modify them.
- `bench/dev/`: data and labels. Read-only. `bench/licenses/`: upstream licenses, not data.

The team's work:

- `README.md`: the project README (what was built, how to run it). Keep it in step with the code.
- `gateway/`: the **scored submission** and **Co-Co Mellum**, the ACP gateway for JetBrains Air. The submission
  is `gateway/gateway.py` (`sanitize`/`restore` CLI, default detector `pre_mellum`), `gateway/Dockerfile` (build
  context `gateway/`, the Dockerfile path to submit), `gateway/detectors.py` (copy of the starter's),
  `gateway/preprocessing/` (step 1) and `gateway/semantic/` (step 2, Mellum2); see `notes/preprocessing.md`.
  The ACP gateway: Copilot CLI works on a sanitized shadow copy of the repo; real values are restored in everything that goes back to Air, and edits are synced to the real
  repo at turn end. `acp_proxy.py` (entry point, ACP transport), `acp_gateway.py` (privacy rules), `shadow.py`
  (shadow copy and sync), `sandbox.py` (bubblewrap around the agent), `rules.py` (per-project user rules, shared
  by the IDE plugin and both gateways), `ide_bridge.py` (JSON-lines bridge for the IntelliJ plugin),
  `acp_smoke.py` (drives an ACP agent the way Air does, without the IDE), `acp_log_summary.py` (summarizes a
  traffic log), `detector_registry.py` (every detector the gateways and the bridge can run), `verdicts.py` (the
  shared per-project verdict file), `test_*.py`. None of the ACP code is used by the scored image.
- `live-gateway/`: **Co-Co Mellum Live**, the second Air gateway. Copilot works on the real repo; a local HTTPS
  proxy masks Copilot's own model requests and restores the streamed answers. See `live-gateway/README.md`.
- `ide-plugin/`: the IntelliJ plugin (Kotlin, Gradle). It highlights what the detector would mask and writes
  *Not a Secret* / *Mark as Secret* into the rules file both gateways read, through `gateway/ide_bridge.py`.
  See `ide-plugin/README.md`.
- Both Air gateways and the bridge get their detectors from `gateway/detector_registry.py` (`MPG_DETECTOR`, default
  `pre_mellum`): the starter's (`starter/detectors.py`) plus the team's `pre`, `pre_strict` (`gateway/preprocessing/`)
  and `pre_mellum` (`gateway/semantic/`, Mellum2 decides what step 1 is unsure of; without `MELLUM_KEY` it asks
  nothing and masks all of it). Repo files get the full detector; free text (ACP prompts, live model requests) gets
  step 1 only, never a Mellum2 call. Mellum2's answers (and docs verdicts) go into a per-project verdict file,
  `$MPG_CACHE/verdicts/<project tag>.json` (`gateway/verdicts.py`, hashes only), which the bridge and both
  gateways read before asking, so a value gets one verdict per project. The live gateway refuses the starter's
  `mellum`.
  Their state (shadow copies, mappings, vaults, rules, logs) lives in `~/.cache/mpg`, or in `MPG_CACHE` if set.
- `bin/`: launchers.
  - `gateway-acp`: ACP entry point of Co-Co Mellum (`gateway/acp_proxy.py`).
  - `gateway-live`: ACP entry point of Co-Co Mellum Live (`live-gateway/live_gateway.py`).
  - `install-air`: registers one of the two launchers in `~/.jetbrains/acp.json`.
  - `cocomellum-bridge`: starts `gateway/ide_bridge.py`, to try the bridge protocol by hand from a shell (the
    IntelliJ plugin runs `<python> -u <checkout>/gateway/ide_bridge.py` itself).
  - `model-view`: prints what Copilot's model received through `gateway-live`, from the gateway's logs.
- `air/acp.json`: an example `~/.jetbrains/acp.json` entry for `bin/gateway-acp` (replace `/path/to/cocomellum`,
  or let `bin/install-air` write it).
- `notes/`: notes on progress. Whenever completing a step, update the relevant notes in here.
  - `challenge.md`: the organizers' task text (rules, scoring, submission, demo, Air bonus).
  - `preprocessing.md`: the detector (step 1 candidates, step 2 Mellum2), scorer facts, scores and fixes over time.
  - `air-integration-checklist.md`: plan, setup and progress of Co-Co Mellum (`gateway/`) in Air.
  - `live-gateway.md`: design, captured Copilot wire format and checklist of Co-Co Mellum Live.
  - `ide-plugin.md`: plan and checklist of the IntelliJ plugin and its bridge.
  - `starter-baseline.md`: offline dev scores of the unmodified starter, its known weak spots, scorer facts.
  - `llm-api-proxy-plan.md`: the plan for an OpenAI-compatible proxy endpoint. Not built; superseded by
    `live-gateway/`. Kept as history.
- `tools/`: dev scripts, not in the image: `eval.py` (fixed tune/holdout split, offline), `rule_stats.py` (hits vs
  damage per step-1 rule), `missed.py` (secrets step 1 never proposes), `mellum_eval.py` (pre_mellum with Mellum2 on
  a few repos), `attribution.py` / `blame.py` (who caused a miss or an over-mask; replay cached answers, no tokens),
  `mellum_probe.py` (one request, prints the key's limits), `check_repos.py`, `docker_gateway_local.sh` (the
  organizers' runner, as the host user).
- `results/`: local score reports, Mellum2 answer cache and logs (git-ignored), e.g. `results/baseline/` from
  `notes/starter-baseline.md`.
- `bench/` is git-ignored: the dev data comes from the challenge kit.

## Gateway contract (checked by `organizers/score.py`)

`sanitize --in DIR --out DIR --map mapping.json` and `restore --in DIR --out DIR --map mapping.json`.

1. Every input file appears in the output under the same path.
2. Replace inline. Never add or remove lines (a span containing `\n` must not be masked).
3. One value, one placeholder, across the whole repo.
4. `restore(sanitize(repo))` reproduces the original bytes. Read and write files as bytes, or with
   `errors="surrogateescape"` the way `starter/gateway.py` does.
5. Mask the secret value only, not the key, the quotes or the whole line. The scorer re-parses
   `.py`, `.json`, `.toml`, `.yaml`/`.yml` and `.js` after replacing placeholders with a neutral literal:
   a placeholder where a literal was is fine, a masked identifier or a broken quote costs integrity.
6. Fail closed: if Mellum2 gives no verdict (429, timeout, empty answer because thinking used up
   `max_tokens`), mask the candidate. Treating no answer as "safe" leaks the whole batch.
7. Time limit: **300 s per repo** for `sanitize` and again for `restore`, container start included
   (`--timeout` of the scorer, default 300). A repo that crashes or times out counts all its secrets as
   leaked. Keep a global time budget and stop asking Mellum2 before it ends; the starter does this with
   `GATEWAY_BUDGET_S` (default 240) and masks the rest.

## Scoring in one paragraph

`Score = 100 × F1(recall, decoy precision) × integrity`. Recall and precision weigh the same, so
masking everything random-looking costs as much as it gains. After the deadline the submitted image
runs once on a hidden set; dev is the only feedback, so keep part of dev aside when you tune.

## Practical facts

- Mellum2: `https://tum-hackathon-api.labs.jb.gg`, model `JetBrains/Mellum2.1-12B-A2.5B-Thinking`,
  OpenAI-compatible `/v1/chat/completions`. Team keys work only with this model.
- Limits come back in every response as `x-ratelimit-*` headers; read them instead of guessing. A team key
  allows few parallel requests (2 at the start of the hackathon). Requests in flight = scorer `--jobs` ×
  `MELLUM_THREADS`, so with the starter's `MELLUM_THREADS=2` run Mellum2 scoring with `--jobs 1`.
- The key is shared by the team, and so are its rate limit and budget (about $1 per million tokens,
  thinking included). Thinking cannot be switched off and costs about 250 tokens per candidate, so
  the token limit binds before the request limit. The starter checks about 300 values in its 240 s budget.
- A full `bench/dev` run with Mellum2 takes many hours and more than the budget. Iterate offline
  (`--detector regex`, or your own detector with Mellum2 switched off), and spend the key on
  `--sample` runs that measure Mellum2 on a few labelled repos.
- Parse the answer by candidate number and treat any candidate without a clear verdict as SECRET.
- Load `.env` with `set -a; source .env; set +a`; `export $(cat .env)` breaks on comments and quotes.
- The Docker daemon has to be running for the image checks.
- `gateway.py` takes `--detector` before the subcommand: `python3 gateway/gateway.py --detector pre sanitize ...`.
- `pre_mellum` without `MELLUM_KEY` asks nothing and masks every ASK candidate, so offline runs of the submission
  are safe and free. `MELLUM_CACHE=<dir>` caches answers by prompt; `MELLUM_REPLAY=1` answers only from that cache.

## Commands

```bash
set -a; source .env; set +a   # MELLUM_KEY=...

# offline baseline, no key needed; --report gives per-repo time and per-secret / per-decoy results
python organizers/score.py --bench bench/dev --gateway "python starter/gateway.py --detector regex" --jobs 8 --report /tmp/report.json

# the team's detector offline (step 1 only), on the whole dev set or a fixed split
python organizers/score.py --bench bench/dev --gateway "python gateway/gateway.py --detector pre" --jobs 8 --report /tmp/pre.json
python tools/eval.py --detector pre --split holdout

# Mellum2 on a fixed sample (same --sample/--seed = same repos); keep --jobs × MELLUM_THREADS within the key's parallel limit
python organizers/score.py --bench bench/dev --sample 5 --seed 1 --jobs 1 --gateway "python starter/gateway.py --detector mellum"
python tools/mellum_eval.py --repos 3 --split holdout     # the submission's pre_mellum; caches answers in results/

# the submission image; by default docker_gateway.sh gives the container NO network, so Mellum2 calls fail
# (a good test of failing closed). With Mellum2 on a sample, give it a network and the key:
docker build -t my-gateway gateway/   # the submission (starter/ for the baseline)
python organizers/score.py --bench bench/dev --gateway "organizers/docker_gateway.sh my-gateway" --jobs 8
GATEWAY_NET=bridge GATEWAY_ENV="MELLUM_KEY=$MELLUM_KEY" python organizers/score.py --bench bench/dev \
  --sample 5 --seed 1 --jobs 1 --gateway "organizers/docker_gateway.sh my-gateway"
```

`restore` always runs without network, in scoring as well: it must work from `mapping.json` alone.

Before reporting a number, run the full dev set offline and through the Docker image, and check the
slowest repo's `time` in the report against the 300 s limit.

Tests of the team's components (offline: no key, no network, no Copilot; every Python test uses a temporary
`MPG_CACHE`):

```bash
MPG_DETECTOR=regex python3 -m unittest discover -s gateway -p 'test_*.py'
MPG_DETECTOR=regex python3 -m unittest discover -s live-gateway -p 'test_*.py'
# needs JDK 25 and a local IntelliJ IDEA 2026.3 (see ide-plugin/README.md, "Build and install")
(cd ide-plugin && ./gradlew buildPlugin test verifyPluginStructure --console=plain)
```
