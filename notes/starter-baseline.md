# Starter baseline and known weak spots

Measured 2026-11-28 on all 236 repos of `bench/dev`, offline (no Mellum2), with an unmodified `starter/`.
The parsers checked were py, json, toml and js. PyYAML was not installed, so YAML parse errors are not counted.
The full per-repo reports are in `results/baseline/{regex,entropy,noop}.json`. `results/` is git-ignored, so
regenerate them with:

```bash
python3 organizers/score.py --bench bench/dev --jobs 8 \
  --gateway "python3 starter/gateway.py --detector regex" --report results/baseline/regex.json
```

## Scores

| Detector  | Score     | Recall (weighted) | Decoy precision | Integrity | Slowest repo |
|-----------|-----------|-------------------|-----------------|-----------|--------------|
| `noop`    | 0.00      | 0%                | 100%            | 1.00      | 1.8 s        |
| `regex`   | **30.57** | 18.9%             | 80.1%           | 0.9997    | 124 s        |
| `entropy` | 20.33     | 57.6%             | 17.6%           | 0.75      | 140 s        |

No repo failed or timed out, and round-trip and placeholder consistency were 100% for all three detectors.

- `entropy` triples recall but destroys precision. It also breaks parsing in 131 of 236 repos, because it
  masks long tokens that are identifiers or parts of unquoted values, not string literals.
- `regex` recall by source: CredData 34.6%, synthetic 10.0%.
- `regex` recall by mutation:

  | Mutation | Recall |
  |---|---|
  | none | 54% |
  | b64 | 60% |
  | rename | 1.6% |
  | comment | 1.5% |
  | stack | 0.9% |
  | camouflage | 2.9% |
  | split | 0% |
  | charcodes | 0% |
  | synth:context | 0% (1802 secrets) |
  | synth:hex | 0% |
  | synth:split | 0% |
  | synth:charcodes | 0% |
  | synth:plain | 10% |

- `regex` decoy precision by source: CredData 79.5%, synthetic 88.3%, plus 734 collateral over-masks
  (162 in synthetic files, 572 in CredData files).

## Known weak spots in `starter/`

1. **`URL_CRED_RE` is quadratic on long base64 lines** (`starter/detectors.py`). The pattern
   `[a-z][a-z0-9+.\-]*://` re-scans the whole run of characters from every start position. In repo
   `bench/dev/7738e44d`, two YAML files with 88k-character base64 lines take about 67 s each, so about 146 s for a
   672 KB repo. A longer blob in the hidden set would hit the 300 s timeout, and every secret in that repo would count
   as leaked. The `mellum` detector runs the same regex inside its `GATEWAY_BUDGET_S`. Fix: anchor the scheme
   (for example, require that it does not follow a scheme character), or skip or limit very long lines.
2. **The `mellum` detector treats missing verdicts as safe.** It keeps only candidates that Mellum2 answers
   `N: SECRET` for. Any number the reply leaves out stays unmasked. AGENTS.md says to treat candidates without a
   clear verdict as SECRET. The detector only fails closed when the whole request returns nothing.
3. **Missing `MELLUM_KEY` crashes the gateway.** `os.environ["MELLUM_KEY"]` raises a KeyError. Running the image
   through `docker_gateway.sh` without `GATEWAY_ENV` therefore fails every repo instead of masking every
   candidate. Scoring always passes a key, so this only affects local tests.
4. **Placeholder collision in `restore`.** `restore` replaces every `<SECRET_N>` in the text, including ones that
   were in the original file (docs, templates). Such a file would get someone else's secret written into it and
   the round trip would break. Dev has no literal `<SECRET_N>` text, so this is a risk for the hidden set only.
5. **`KEYWORD_RE` false positive breaks TOML.** In `bench/dev/78e5819e/app/a3f07a59.toml`, the line
   `passlib = {extras = [...]}` matches `pass…=` and `{extras` gets masked. The file no longer parses. This is
   the only parse failure for `regex`. Values that start with `{` or `[`, and keys like `passlib`, should be
   excluded.
6. **Spans that contain a newline are skipped silently.** Such a secret is left in the output with no
   warning. PEM keys are the only exception, because they are masked line by line.

## Scorer facts worth remembering

- Recall weight: plain CredData secrets count 1, mutated and synthetic secrets count 2.
- A secret counts as leaked if any window of 60% of its length (at least 8 characters) is still present.
  Values shorter than 8 characters count only on an exact match. Windows that also occur elsewhere in the
  original file are ignored.
- Every masked span that touches no label counts as one more damaged decoy. This is uncapped in synthetic files.
  In CredData files it is capped at 1 per line and 25 per file, and lines that look like credentials or contain
  an email are excused.
- Integrity = round trip × parse share × (0.5 + 0.5 × consistency).
- The scorer checks `.yml`/`.yaml` only if PyYAML is installed, and `.js` only if `node` is on PATH (it was for the
  run above). Install PyYAML so the local numbers match what the final scoring checks.
