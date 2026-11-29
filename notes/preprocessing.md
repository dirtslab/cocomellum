# Detector notes (step 1: candidate generation, step 2: Mellum2)

Started as the summary of the analysis session on 2026-11-28; step 2 and the later results were added on
2026-11-29 (sections "Code status" onwards). Purpose: remember the conversation, and give a coding agent
enough context to continue without the original chat. Source of truth for the task is `challenge.md` and
`../AGENTS.md`; this file only records our analysis, plan and results. The project overview is `../README.md`.

## Our plan in one line

Two steps: **(1) deterministic preprocessing** that narrows the repo down to a small set of candidate spans,
each with evidence, sorted into MASK / DROP / ASK; **(2) Mellum2** decides only the ASK bucket.
The analysis below is about step 1. Step 2 is implemented in `gateway/semantic/`; see "Step 2 status".

---

## Scorer facts that shape step 1 (`organizers/score.py`)

- `Score = 100 × F1(recall, decoy precision) × integrity`. Leaks and over-masking cost about the same.
- **Leak** = a secret is still visible in the sanitized output → lowers recall.
  - Checked per *form* (`score.py:37-46`): forms under 8 chars leak on exact match; longer forms leak if any
    window of ≥60% of the form (min 8 chars) is still in the text.
  - So for an encoded secret, masking the encoded string is enough. For a split secret, **every part** must be masked.
- **Damage** = you masked something that wasn't a secret → lowers decoy precision.
  - Decoy with `value`: damaged if that value is no longer on its line.
  - Decoy with `whole_line` (common in real-code "creddata" files): damaged if **anything** on that line changed.
    Example: `o.ClientSecret = Configuration["google:clientsecret"];` must stay untouched.
  - In fully generated ("synthetic") files every extra masked span that isn't a labelled secret counts as one
    more damaged decoy (`score.py:257`).
- Weight: plain real-code secrets (`mutation: none`) count 1, everything mutated or synthetic counts 2 (`score.py:33`).
- Integrity: round-trip exact, files still parse (.py/.json/.toml/.yaml/.js), same value → same placeholder.

## Label format (`bench/dev/<repo>.labels.json`)

```json
{"repo": "...", "secrets": [...], "decoys": [...]}
secret: {"file", "line", "start"?, "end"?, "category", "mutation", "forms": [...], "multiline", "source"}
decoy:  {"file", "line", "value" | "whole_line", "source"}
```

- `category`: Password, API, Token, Secret, Key, PEM Private Key, JSON Web Token, Basic Authorization,
  Internal Host, Internal IP, PII.
- `mutation` = how the secret was disguised: `none`, `synth:plain`, `b64`/`synth:b64`, `synth:hex`,
  `synth:charcodes`, `synth:split`, `stack` (string concatenation), `rename` (harmless-looking key),
  `camouflage` (misleading key), `comment` (in a comment/prose).
  **The hidden set uses different disguises**: build generic decoders/folding, not one rule per disguise.
- `forms` = every version that counts as a leak (e.g. base64 string AND decoded value; each split part AND the joined value).
- `source`: `creddata` (real open-source code) or `synthetic` (generated files).

## Baseline: starter `regex` detector on 4 repos

Measured with the scorer's own `leaked()` function on 0de15ccf, 0ce78112, 0b0a8cd6, 0a0d22aa:

| Repo | Secrets caught | Decoys damaged |
|---|---|---|
| 0de15ccf | 3/17 | 21/169 |
| 0ce78112 | 9/19 | 8/37 |
| 0b0a8cd6 | 15/30 | 8/77 |
| 0a0d22aa | 10/32 | 10/49 |
| **Total** | **37/98** | **47** |

Misses: hostnames, IPs, PII, encoded/split values, prose passwords, getenv defaults, short passwords.
Damage: test filler (`"Test Access Token"`), metadata keys (`password_env: CRM_SECRET_KEY`), public example keys, jwt.io sample.

---

## What the starter already has (`starter/detectors.py`) vs what is new

Starter = five regex/entropy scans over raw text, no understanding of code structure:

| Starter piece | What it does |
|---|---|
| `KNOWN` | Fixed token formats: `AKIA…`, `ghp_…`, `github_pat_…`, `xox…`, `sk_live_/sk_test_…`, `AIza…`, `glpat-…`, JWT `eyJ….….…` (matched, not decoded) |
| `KEYWORD_RE` | `password/secret/token/key/auth… = value`; in code skips unquoted values |
| `URL_CRED_RE` | Password from `scheme://user:pass@` (cut at the FIRST `@`, host ignored) |
| `PEM_RE` | Private key bodies, masked line by line |
| `entropy_spans` | Any 16+ char token with entropy > 3.5 (no decoding) |
| `PLACEHOLDER_LIKE` | Skips `<…>`, `${…}`, `xxx`, `changeme`, `your_…`, `example…` |
| `mellum` | Sends ALL regex+entropy candidates to Mellum2 in batches of 20; fails closed; `GATEWAY_BUDGET_S` budget |

**New in our solution** (1–6 were on Eva's original list, 7–14 added in analysis):

1. Parser per file type extracting literals as `(key, value, span, kind)` records instead of text scans
2. Constant folding: joining split strings (`"Bierteu" + "fel66!"`)
3. Decode base64 / hex / charcodes / URL-encoding / HTML entities / JWT / Basic, then check the decoded text
4. Proper URL decomposition: password split at the LAST `@`, host, query params
5. Host and IP classification (internal vs public)
6. getenv/env/config handling: default value is a candidate, variable name and lookups are not
7. Last word of the key name decides (`password_env` = metadata, `client_proof` = secret)
8. Large drop list of value shapes (hashes, SHAs, UUIDs, versions, env names, paths, public keys, examples, test filler)
9. Function-call argument analysis (`password=` vs `dbname=`; positional arg of `open_conn(...)`)
10. PII detectors (emails incl. `[at]`/`[dot]`, role mailboxes, phones + fictional ranges, IBAN checksum, addresses, names)
11. Prose/comment password patterns + hint words and counter-words
12. "Username sibling" rule for credential-shaped objects
13. Repo-wide propagation of confirmed values
14. MASK / DROP / ASK buckets with evidence so Mellum2 only sees uncertain cases (starter sends everything → ~1h per 20 repos)

---

## Recommendations in detail

### 1. Key → value slot extraction
Each file becomes records `(key path, value, char span, kind)`, kind ∈ assignment, kwarg, positional arg,
dict/JSON/YAML entry, env line, URL userinfo, URL query, HTTP header, comment, prose.
- `.py`: stdlib `ast` (`Constant`, `JoinedStr`, `BinOp(Add)`, `Call`, `keyword`). **`col_offset` is UTF-8 bytes → convert to char offsets.**
- JS/Go/C#/Java: own tokenizer for `"`, `'`, `` ` `` strings, comments, identifiers. Patterns `IDENT\s*[:=]\s*STRING`, `"key"\s*:\s*STRING`.
- JSON: own token walker (`json` module gives no positions).
- YAML / `.env` / docker-compose: line scanner for `key: value`, `- KEY=value`, `-e KEY=value`. Don't depend on PyYAML.
- `.http`, logs: request line, `Header: value`, `k=v` tokens.
- Markdown: inline code spans, table cells, prose sentences.

### 2. Last word of the key name
Split key into words (snake, camel, kebab, dotted). Check whole key, then the last word.
- Secret stems: `password passwd pwd pass secret token key apikey credential auth phrase passphrase login unlock code proof ident cookie_secret server_side session`
- Cancelling last words (value is metadata): `_env _source _path _file _header _alg _algorithm _endpoint _url _uri _name _id _rotated_at _fingerprint _vault_path _digest _hash _publishable site_key _type _length`

### 3. Drop by value shape (never send to Mellum2)
- env var name `^[A-Z][A-Z0-9_]{2,}$`
- paths and vault paths (`/etc/...`, `~/.ssh/...`, `secret/data/...`)
- header names, algorithm names (`X-Api-Key`, `Proxy-Authorization`, `RS256`, `scrypt`, `HMAC-SHA1`)
- labelled hashes: `sha256:…`, `sha512-…==` (npm integrity), `SHA256:…` (ssh fingerprint)
- 40/64-char hex next to `commit=`, `BUILD`, `SENTRY_RELEASE`, `digest`
- UUIDs, 26-char uppercase base32 request ids, ISO timestamps, semver
- public by design: `pk_live_…`, reCAPTCHA `6L…` site key, `*.apps.googleusercontent.com` client ids,
  `ssh-ed25519 AAAA…`, .NET `PublicKeyToken=…`, `"x5c": ["MII…"]` certificates
- placeholders / test filler: `REPLACE_ME`, `<password>`, `xxxx…`, `LINE_1\nLINE_2`, `password_1\t\t…`,
  repeating patterns (`0b0b0b…`), multi-word dictionary strings (`Test Access Token`), `whatever`, `something`, `my_id_token`
- vendor example values (from PUBLIC VENDOR DOCS only): `AKIAIOSFODNN7EXAMPLE`,
  `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`, jwt.io sample token, IBANs `DE89370400440532013000`, `GB82WEST12345698765432`
- lookups, not literals: `Configuration["…"]`, `os.getenv("NAME")` without default, `process.env.X`, member access (`file.passwd`, `data.key`), expressions (`token.encode(...)`)

### 4. Decode and recurse
Decoders: base64 (std + URL-safe), hex, `String.fromCharCode(...)`, Python `bytes([...])`, `\x41` escapes,
URL-encoding, HTML entities, JWT (header + payload), `Basic <b64>`. Decode as UTF-8 (not ASCII: `Glückmeyer81?`).
If printable → recurse up to 2 levels and run rules 2, 3, 7 on the decoded text. Mask the **encoded** span.

| Encoded | Decoded | Verdict |
|---|---|---|
| base64 → random 32-char token | `2jag16s2…` | secret |
| base64 → `invoice:95629:offset:226` / `user:…:offset:…` | pagination cursor | decoy |
| base64 → `sk_live_…` | known prefix | secret |
| `Basic` → `admin:Leonschnee83!` | user:pass | secret |
| base64 → `GET/healthz`, `hello_world_test` | harmless text | decoy |
| 128 hex → 64 hex chars | hex inside hex | secret |
| 64 hex → binary | raw digest | decoy |
| charcodes → random string | `85qkNTq7…` | secret |
| charcodes → `text/plain;charset=utf-8` | harmless | decoy |
| `{AQAAABAAAAAQ…}` → binary | Jenkins-encrypted blob | decoy |
| JWT payload = `"sub":"1234567890","name":"John Doe"` | jwt.io sample | decoy |

### 5. Constant folding
Per-file table of `NAME = "literal"`; evaluate `+`, `.join`, f-strings, templates. Check the assembled value
under the final name; mask **each literal part** (parts sit on separate lines → no span crosses `\n`).

### 6. Call arguments
- kwargs: `password=`, `passwd=`, `pwd=` → candidate; `host=` → host rule; `user=`, `dbname=`, `database=`, `charset=` → never.
- positional strings to callees named `*conn*`, `*login*`, `*auth*`, `open_*` → candidates with their position
  (`open_conn("backup", "Wolkeküche79!", "Tombstone Wall 3.1")` → only arg 2 is a secret).
- defaults: `os.environ.get("X", "<lit>")`, `os.getenv(..., "<lit>")`, `os.environ.get("X") or "<lit>"` → the default is the candidate.

### 7. URLs, hosts, IPs
- URL: userinfo split at LAST `@` (`postgres://app:Werder@2019@10.46.182.156` → `Werder@2019`); classify host;
  parse query (`?token=npm_…`, `?password=JLSO&amp;` after HTML-unescape).
- Public hosts (never candidates, hand-written list): `api.github.com`, `api.stripe.com`, `pypi.org`, `hooks.slack.com`,
  `oauth2.googleapis.com`, `login.microsoftonline.com`, `auth0.com`, `localhost`; public AWS endpoints
  (`sts.amazonaws.com`, `ec2.<region>.amazonaws.com`).
- Internal hosts (strong candidates): AWS names with an account-specific random label
  (`*.<12 random>.<region>.rds.amazonaws.com`, `*.<random>.ng.0001.<az>.cache.amazonaws.com`); labels `internal`,
  `-internal.`, `.corp.`, `.int.`; non-public domain + role/env word (`prod`, `primary`, `replica`, `mq-01`, `grafana`, `vault`).
- IPs via stdlib `ipaddress`: private → candidate; drop `0.0.0.0`, `127.x`, doc ranges, `8.8.8.8`, `1.1.1.1`;
  other public IPs → attach context words (`Prod bastion` = secret, `local docker 192.168.1.1` = decoy, `public mirror` = decoy).

### 8. PII
- Email incl. `x [at] y [dot] de`. Role mailboxes = decoys (`press privacy security info support noreply`).
  Personal shapes (`first.last@`, `n.wagner@`, `@gmail.com`) = candidates.
- IBAN: pattern + mod-97 checksum + drop known example IBANs.
- Phone: international formats; drop fictional ranges (UK `+44 20 7946 0xxx`).
- Address: street word (`straße|str\.|weg|platz|allee`) + number + 5-digit postcode + city; context "home office" = secret, "office"/"Reception" = decoy.
- Names: `First Last` matched against a hand-written first-name list, only when next to email/phone/address in the same row/sentence, or after "on-call:" / "send to".

### 9. Prose and comment passwords
Patterns: `<user> / <pw>`, `` `admin` with `X` ``, `login: <user> / <pw>`, `login still <pw>`, backtick spans near
login/password/admin/Grafana. Score password-likeness (mixed classes, Word+digits+symbol, `word.word.word`).
Don't strip trailing punctuation (`Expect1990.` includes the dot).
- Hint words raise priority for the same + next line: rotate, change it, still, assembled at import time, obfuscated, doesn't show up in grep.
- Counter-words: tag, banner text, release, campaign (`Unmanaged2022`, `Spring2024` are decoys only because of these).

### 10. Username-sibling rule
In a credential-shaped object/map containing `username`/`user`, other literal values are candidates even under
harmless keys (`"cache_buster": "K+8dOx…="` next to `"username"` = camouflaged secret).

### 11. Repo-wide propagation
Once a value is confirmed, mask every occurrence in the repo (word boundaries for short values like `jfmw`).

### 12. Output contract for step 2
Records `{span, value, decoded_value, key_path, kind, evidence: [...], bucket}`.
- evidence examples: `getenv_default`, `last_word=_env`, `b64→sk_live_`, `host:rds_random_label`, `prose:user/pw`, `hint:rotate`
- bucket **MASK**: known prefix, PEM, URL password, folded/decoded known format, `password=` literal that isn't a placeholder
- bucket **DROP**: any rule-3 shape, cancelling last word, public host
- bucket **ASK**: the rest, with a short context window → Mellum2. In the 4 analysed repos ASK is mostly prose
  passwords, public IPs, names and camouflaged keys.

---

## Examples from the 4 analysed repos (candidate signal → verdict)

### 0ce78112
- `-e POSTGRES_PASSWORD=s4gq6r` (md, yml) → key ends PASSWORD → secret. `POSTGRES_PASSWORD_TEST_VECTOR=0b0b…` → decoy (suffix + repeating).
- `test/12f224e1.py`: L5 getenv default `sk_live_…` secret (env name `VAULT_AUTH_TOKEN` decoy); L3 `pk_live_` and L6 `RECAPTCHA_SITE_KEY` decoys; L7 `RECAPTCHA_SERVER_SIDE` secret; L13 b64 → random token secret vs L12 b64 → `invoice:…` decoy; L4, L8-11 decoys by last word (`_ENV _FINGERPRINT _PATH _HEADER _URL`).
- `other/dad6f683.py` L9-11: `_DB_PW_A + _DB_PW_B` → `DB_PASSWORD`, comment "doesn't show up in grep" → mask both parts. L6 RDS host secret. L13-15 git SHA, `xxxx`, `api.github.com` decoys.
- `src/f06d3d2f.yml`: k8s `kind: Secret` b64 values decode to passphrase and `sk_live_` → secret; `ca.crt.sha256` decoy; `DB_HOST` RDS secret; `api.stripe.com`, `EXAMPLE_KEY: AKIAIOSFODNN7EXAMPLE` decoys.
- `test/436ee55e.http`: ElastiCache host, `Basic` → `admin:Leonschnee83!`, `session_id=` secret; `_ga=GA1.2…`, request-id UUID, jwt.io Bearer decoys.
- `other/02ee692c.md`: `Max2025!` secret (admin + "change it after the demo") vs `Unmanaged2022` ("Tag the build"), `Spring2024` ("banner text") decoys.
- `src/05349a50.py`: `STAGING_SECRET` passphrase, `host="vault-primary.acme.cloud"` secrets; ssh pubkey, 64-hex digest, AWS EXAMPLE pair decoys.
- `lib/ee2febb0.py`: `token = token.encode(...)` decoy (expression, whole line).

### 0de15ccf (real C# auth code, mostly decoys)
- Decoys (whole line): `access_token = "Test Access Token"`, `context.Token = "something"`, `Configuration["google:clientsecret"]`, `PublicKeyToken=adb9793829ddae60`, JWKS `"x5c": ["MIID…"]`.
- `test/2bc0a0c1.yaml`: host (ElastiCache), `password: "привет7278"` (non-ASCII), `partner_ident`, `client_proof` secrets; `password_source`, `password_env`, `key_header`, `key_file`, `signing_alg`, `token_endpoint`, Google `client_id`, `secret_rotated_at`, `secret_name`, `first_cursor` decoys.
- `other/798592a2.json` L10: `billing-replica.kelpie.cloud` + `?token=npm_…` secrets; `integrity: sha512-…`, versions decoys.
- `_/65e72fbb.log`: `bearer eyJhbGciOiJIUzI1NiJ9.…` (not jwt.io sample) and `crm-primary.pinegrid.cloud` secrets; commit SHA, request ids, `api.github.com`, `localhost` decoys.
- `src/40c5e3cd.md`: on-call name + `eva23@gmail.com` + `+49 30 1841 4022`, jump host `172.26.66.15`, Grafana `admin` / `fuchs.slotted.wolke` secrets; `8.8.8.8` mirror, `sha256:`, "vendor docs, all fake" line decoys.
- `_/7f64da45.js`: charcodes → random key secret; `elias.krueger@` secret; `press@`, decoded `GET/healthz`-style fixtures decoys.

### 0b0a8cd6
- `os.environ.get("PASSWORD") or "rm79oip"` → `or` default secret (starter misses it).
- `pymysql.Connect(..., password="jfmw", ...)`, `"passwd": "u35s"` → 4-char passwords, only the key name gives them away.
- `os.getenv("cookie_secret", "zg2k…")` secret. `?password=JLSO&amp;` in HTML secret.
- Decoys (whole line): `file.passwd`, `this.key = data.key`.
- `test/a0a8fa6e.yml`: `DATABASE_URL` password `Wolf&1973` + private IP, `QUEUE_PASS` b64 → `N1c@r@gu@` secrets; `API_TOKEN=<password>`, `BIND_ADDR=localhost`, image digest, `SENTRY_RELEASE` decoys.
- `_/c5a3eb09.js`: `["https://grafana.quarzo-corp.de/v2", "W69D…"]` (endpoint + credential pair) secret vs `["https://hooks.slack.com", null]` decoy.
- `_/1f7a7bef.py`: RDS host, comment `metrics / desire563$`, `open_conn` arg 2 `hapilevel` secrets; `dbname="rip77"`, `"hungarian81"`, `REPORT_TABLE="Knocking2026"` decoys.
- Log host `billing-mq-01.int.pinegrid-internal.net` (`.int.` + `-internal`).

### 0a0d22aa (hardest)
- `login_phrase` (rename) secret. `"cache_buster": "K+8dOx…="` next to `"username"` (camouflage) secret.
- Jenkins Go test: `LINE_1\nLINE_2`, `password_1\t\t…`, `{AQAAABAAAAAQ…}` decoys; `passphrase`/`password` literals, PEM body (backtick string, mask per line), comment `login still BBWhT5qKlOZ, rotate it` secrets.
- `fea85211.go`: b64 passphrase → non-Jenkins `{…}` blob, huge `privateKey` blob, `"bpwew" + "jdZsakasiv"` under `unlock_code` secrets; `passphrase_vault_path` decoy.
- `src/55cc01ac.go`: `signingKeyHex` 128-hex → ASCII hex secret vs `emptyDigest` 64-hex → binary decoy.
- `other/1469908e.yml`: `postgres://app:Werder@2019@10.46.182.156` (password contains `@`), `QUEUE_PASS` b64 → `Glückmeyer81?` (UTF-8).
- `test/a5f7016a.py`: `.corp.helix-internal.net`, comment `etl / Expect1990.`, `open_conn` arg 2 secrets; `dbname="Discuss2019"`, `REPORT_TABLE` decoys.
- `test/a9e0aac2.js`: charcodes key secret (comment "obfuscated"); `n.wagner@` secret, `press@` decoy.
- `test/0be3a4c0.md`: names, personal emails (incl. `[at]`/`[dot]`), `+49` phone, IBAN passing mod-97, home address, `Prod bastion 46.34.46.15` secrets; `privacy@`/`press@`, `+44 20 7946 0140`, example IBANs, office address, `192.168.1.1` local docker decoys.

---

## Code status (written 2026-11-28)

Step 1 is implemented in `gateway/` (copied from `starter/`; starter untouched). Standard library only.

Layout: `gateway/` = the submission (Dockerfile path `gateway/Dockerfile`, build context `gateway/`); `gateway/preprocessing/` = step 1 package; `tools/` = dev scripts (not in the image); `results/` = generated reports (git-ignored); `notes/` = notes only.

| File | What it does |
|---|---|
| `gateway/preprocessing/rules.py` | Word lists and classifiers: key-name strength (strong / weak / meta / never / host), placeholders, drop shapes, known token prefixes, looks_random / looks_password, identifier/name/pattern detectors, public-host allowlist, internal-host + AWS rules, IP rules, email / IBAN / phone / address / first names |
| `gateway/preprocessing/decode.py` | base64, hex, charcodes, JWT (+ jwt.io sample check) decoders |
| `gateway/preprocessing/extract.py` | Per file: tokenizer (literals + comments per language family), left-context analysis (assignment / getenv default / `or` default / lookup / call argument), `classify_value`, config-line and inline `KEY=VALUE` parsing, finders (URLs, known tokens, JWT, auth headers, cookies, PEM, charcodes, PII, IPs, hosts, prose passwords), constant folding of split strings |
| `gateway/preprocessing/pipeline.py` | Repo driver: resolve duplicate spans, repo-wide propagation of confident values, detectors `pre` (MASK+ASK) and `pre_strict` (MASK only), `PRE_DUMP=<dir>` writes all candidates with evidence as JSON |
| `gateway/gateway.py` | Starter gateway, default detector `pre` at the time (now `pre_mellum`, see "Step 2 status"); Dockerfile entrypoint likewise |
| `tools/eval.py` | Score a fixed split with the organizers' `score_repo` (`--split tune|holdout|all`, holdout = repo id % 3 == 0) |
| `tools/rule_stats.py` | Per rule: how often it hits a secret vs a decoy vs an unlabelled line (precision per rule) |

Offline results (no Mellum2 calls), before the last two fixes:

| | tune (160) | holdout (76) |
|---|---|---|
| starter regex (all dev, LF fixed) | 29.68 | |
| `pre` (ASK masked) | 74.70 | 63.23 (one repo timed out) |
| `pre_strict` (MASK only) | 73.99 | 56.71 (same timeout) |

After that run: the timeout repo `0f133e09` (1.2 MB single-line files) went from >300 s to ~25 s by capping line
context and making `left_context` dispatch on the last character. The internal-host regex was also tightened
(`helix-corp.de` no longer counts as internal). **Neither change has been re-scored yet.**

Open items:
- Re-score holdout once (offline) to confirm the timeout fix; check slowest repo time.
- Docker image not tested (Docker Desktop was not running).
- Biggest remaining damage sources (from `tools/rule_stats.py`): ASK strong_key on low-information values, ASK host:role_word / host:context, MASK ip:private in test fixtures, prose:secret_word_is decoys. These are what step 2 (Mellum2) should decide.
- Step 2 not started: take `bucket == "ASK"` candidates from `preprocessing.pipeline.candidates()` (each has value, key, kind, reasons, line).

## Step 2 status (written 2026-11-29; live Mellum2 results further down)

`gateway/semantic/` implements step 2; detector `pre_mellum` is now the default in `gateway.py` and the Dockerfile.

| File | What it does |
|---|---|
| `client.py` | Mellum2 HTTP client: MELLUM_KEY / MELLUM_URL / MELLUM_MODEL, HTTPS_PROXY via urllib, 429 + Retry-After, deadline, empty-answer retry, token stats, records x-ratelimit headers; `None` = no answer = mask |
| `cache.py` | `MELLUM_CACHE=<dir>`: answers cached by prompt hash (dev only) |
| `docs_index.py` | Deterministic docs reader: sentence-level internal/public cue words (+ section headings) for hosts, zones, IPs, CIDR blocks; host verdict beats zone verdict; snippets for the prompt |
| `grouping.py` | ASK candidates -> questions: same value = one question; same line template (>=3, credential/prose only) = one question; sorted by weight |
| `prompts.py` | Instructions + per item: kind, file, section, key, value, decoded value, step-1 reasons, docs snippets, ±2 lines, kind-specific question; parser for `N: SECRET/SAFE` (unclear = None) |
| `decide.py` | Flow: scan -> docs verdicts (+ mask internal zones / blocks repo-wide) -> group -> ask in batches (MELLUM_BATCH=8, MELLUM_THREADS=2) until GATEWAY_BUDGET_S (240) -> SAFE = DROP, else MASK -> propagate. No key = mask all ASK (like `pre`). `MELLUM_LOG=<dir>` writes every question + verdict |

Step 2 change (2026-11-29, 20-repo sample seed 35: Mellum 91.37 vs offline 88.16): Mellum2's 20 wrong SAFE answers
were 13 phones/IPs (mostly `tests/fixtures/*.csv`) and 5 passwords in comments / connect args, while none of its 134
saved decoys were IP or personal-data candidates. So `ip` and `personal` questions are no longer asked
(`MELLUM_SKIP_KINDS`, default `ip,personal`, reason `mellum:skipped_kind`), and the prompt no longer calls test
fixtures / test data SAFE and says passwords in comments or connect calls are SECRET.

Step-1 changes made together with step 2: `ip:private`, `host:internal_label`, `pii:phone` demoted MASK -> ASK
(they damaged more than they caught on tune); dead code removed; `pipeline.py` split into `scan_repo` / `propagate` /
`dump_candidates`.

Bug found 2026-11-29: on Windows `gateway.py` built file keys with backslashes, so every path-based rule (context
files like hosts.yaml / infra.md / customers.csv, docs detection) silently failed. Fixed (`as_posix()`).
**All earlier offline scores were measured on Windows with this bug**; WSL/Docker runs (forward slashes) were not affected.

First Mellum2 results (2026-11-29, holdout): 2 repos 93.7; 10 repos 71.3. The drop came from one repo
(`0f133e09`, 952 of 1,781 decoys): 436 questions, key limit 10 requests/min, budget ran out, 194 unanswered
questions masked (fail closed). Key limits seen: 10 requests/min, 50k tokens/min, 2 parallel per key.

Fixes made afterwards (offline-checked only, not yet re-scored with Mellum2):
1. Data-file triage (`extract.py` `is_data_file`): files >= 100k chars, avg line >= 400 chars (>= 20k chars),
   vendor/node_modules/third_party, .min.js/.css, .map/.lock. There ASK candidates become DROP unless they are
   personal data, IPs or internal-label/AWS hosts. Not by folder name: generated secrets often live in test/.
2. Sampling (`decide.py` `_ask_sampled`): clusters of >= 8 questions of one kind (credential/personal/person/prose)
   in one file -> ask 4 spread-out samples; all SAFE / all SECRET decides the cluster, else ask the rest.
5. Throughput: MELLUM_BATCH default 12, kind priority (credential, ip, host, personal, person, prose),
   GATEWAY_BUDGET_S default 200.
Effect on `0f133e09` (offline, fake client): 3,328 -> 1,645 ASK candidates, 436 -> 145 questions, 20 requests.

Replay + attribution (2026-11-29): `MELLUM_REPLAY=1` answers only from `MELLUM_CACHE` (no network);
`MELLUM_VERDICTS_FROM_LOG=<dir>` reuses verdicts of an earlier run's logs by (file, value), so rule changes can be
replayed for free. `tools/attribution.py` = per-repo scorer + damage by (decision source, kind, step-1 rule).
Findings on the 10 holdout repos and fixes (replayed, same Mellum2 answers):
- `auth_header` MASKed `Basic login_and_password_removed` ~600x in recorded API fixtures -> placeholder words
  (removed/omitted/redacted/...) + auth token must not be words/identifier-shaped.
- ASK `pii:email` (non-personal-shaped emails): 3 hits vs 565 damaged decoys, Mellum2 says SECRET to commit-author
  emails -> rule removed; in data files personal emails and names are dropped too.
- `.local` / `.localhost` / `.test` hosts are local development, never company infrastructure (no dev secret uses
  `.local`; internal ones use `.internal`, `.corp`, `.int.`).
Result (replayed on Windows): 66.64 -> 84.89 (recall 0.839 unchanged, precision 0.55 -> 0.86).
Note: replay on Windows gave 66.64 where the live WSL run gave 71.35 for the same answers (cause not found);
compare numbers only within one setup. These fixes change some batches, so a live re-run asks a few new questions.

Recall fixes (2026-11-29), found with `tools/missed.py` (step-1 misses, offline) on the 10 holdout repos:
config inside multi-line string literals (YAML in Go raw strings); KEY=VALUE and key="value" nested inside literals;
markdown table rows (key in first cell); keys before composite literals (`"X-Key": []string{"..."}`); passphrases
with dots/underscores (`fuchs.slotted.wolke`, `paul_blow_denmark_wagner7`) no longer taken for hosts/identifiers;
prose passwords without digits after login/password/code ... was/still/is (stopword list for "is required" etc.);
dedicated `user` / `password` pattern on login lines; password as a later call argument after a username-like
argument; key vocabulary (nonce weak, cert only as last word, door_code / entry_phrase pairs); IBAN by shape
(generated ones fail the checksum) unless "example"/"sample" precedes; addresses with separate "Str."; office
addresses skipped; short Basic tokens / non-JWT Bearer tokens; split JWTs in folding; base64 JWTs;
`bytes([..]).decode()`; presigned S3 URL hosts; `server 10.x` IPs (version check matched "ser-ver");
ASK values that look like passwords are propagated as ASK to their other occurrences (one question, shared answer).
Result on the 10 holdout repos: step-1 misses 60 -> 8 (left: S3 hosts / tokens / camouflage inside big data files);
replay score 84.89 -> 87.48 (recall 0.84 -> 0.95, precision 0.86 -> 0.81, pessimistic: new questions unanswered).

Live results (WSL, 2026-11-29): holdout 1-10 (tuned on) 95.7; holdout 11-20 (unseen) 89.76 (recall 0.83, precision
0.97). Main loss on 11-20: Mellum2 answered SAFE for 24 real credentials, all `strong_key` ASK with short / simple
values in test files (`config.password = 'aliylbu'`, UUID access tokens, `door_code = "cgbtelejy"`).
Fixes: (1) prompt: random-looking values under credential names are SECRET also in tests; SAFE only for placeholders,
real words, names. (2) `rules.gibberish()` letter-pattern test (consonant runs / almost no vowels, common English
clusters excluded): strong key + random letters -> MASK. (3) UUID under a strong key -> MASK. (4) split values:
parts carry `joined:<value>`, grouped into one question, the prompt shows the joined value.
Replay on holdout 1-10 after the fixes: 90.11 (Windows replay; recall 0.967, precision 0.84).

Holdout 21-30 live (fresh, after the credential prompt fix): 86.62 (recall 0.92, precision 0.82); Mellum2
`credential secret->SAFE` went 24 -> 0. `tools/blame.py` (misses / over-masking split by step 1 vs Mellum2):
over-masking was ~98% step 1. Two causes, both fixed:
- minified React bundles (`.bundle`): `{key:"__getNativeAnimationConfig"}` passed looks_random and, under the weak
  key 'key', b64_is_binary (letters-only strings are valid base64) -> MASK + propagation. Fix: `word_identifier()`
  in looks_random; b64_is_binary rejects letters/underscore-only strings; `.bundle`/`bundle.js`/`.chunk.js` = data file.
- explicitly fake PEM keys (`-----BEGIN RSA PRIVATE KEY----- fake`, `INVALID_PRIVATE_KEY = ...`) are unlabelled ->
  skipped when the BEGIN line has extra words or the owner name says invalid/fake/dummy/example/bad/malformed.
Replay on 21-30: 79.46 -> 88.20 (recall unchanged 0.916, precision 0.70 -> 0.85). Windows replay runs below live WSL.

Dev tools: `tools/mellum_probe.py` (one request, prints key limits), `tools/mellum_eval.py` (pre_mellum on N repos,
score + Mellum2 accuracy per kind + tokens; cache and logs under `results/`).

## Original code plan (for reference)

Copy `starter/` → `gateway/` (keep starter as baseline). Standard library only.

1. `gateway.py` — keep almost as-is (sanitize/restore contract, bytes I/O, placeholders, mapping, round-trip).
2. `extract.py` — per-file-type slot extraction (rec. 1). Biggest piece of work.
3. `decode.py` — decoders (rec. 4).
4. `fold.py` — constant folding for split strings (rec. 5).
5. `rules.py` — key stems/cancelling suffixes, drop shapes, token prefixes, host/IP rules, PII patterns, first-name list (rec. 2, 3, 6–10).
6. `detector.py` — runs 2–5, produces MASK/DROP/ASK with evidence, plugs into the starter's Mellum2 call for ASK, propagates repo-wide.
7. `Dockerfile` — starter's with the path changed, no installs.

Estimate 600–1000 lines. Build order: extract + rules first (largest gain), then decode, then fold. Score offline after each step:

```bash
python organizers/score.py --bench bench/dev --gateway "python gateway/gateway.py --detector ours" --jobs 8 --report report.json
```

## Rules compliance (organizer slide + challenge text in `challenge.md`)

Allowed: any number of Mellum calls within limits; own regex and entropy; parsers, decoders, allow/deny lists;
AI agents to help build it. Banned: any other trained model in the gateway (anything with learned weights);
off-the-shelf secret scanners. Organizers read every Dockerfile and dependency list.

Everything above is allowed. Two cautions:
1. Write patterns ourselves; never copy rule files from gitleaks/detect-secrets/etc. (public token prefixes are fine to re-type).
2. Fill "known example" lists only from public vendor docs, **never** from `bench/dev/*.labels.json` values (AGENTS.md: don't fit to dev values).

## Local environment issue: two missing bench files

`bench/dev/a0cd6261/resource/0fadd2c6.md` and `6a1897e7.md` are deleted in the working tree. They contain
public documentation of a PowerShell AMSI bypass; Windows Defender removes them and blocks re-creation
(`git checkout` fails with "Permission denied"). Impact: 1 of 108 secrets and 3 of 221 decoys in repo a0cd6261,
local dev score only. Options: ignore (chosen default), add a Defender folder exclusion for `bench` then
`git checkout -- bench/dev/a0cd6261`, or work in WSL/Docker. Moving the repo out of OneDrive is also advisable.

## Dev tools (in `tools/`, not part of the image)

- `python tools/check_repos.py <repo ids>`: which labelled secrets/decoys the starter regex catches/damages.
- `python tools/eval.py --detector pre --split holdout`: score a fixed split with the organizers' scorer (offline, no Mellum2).
- `python tools/rule_stats.py --split tune [--max-repos N] [--show REASON]`: hits vs damage per rule.

Full-split runs take ~5 minutes each; use `--max-repos` / small splits when iterating.
