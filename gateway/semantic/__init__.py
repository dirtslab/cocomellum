"""Step 2 of the gateway: Mellum2 decides the uncertain (ASK) candidates from step 1, with semantic context.

client.py      Mellum2 HTTP client: key/URL from env, HTTPS_PROXY, 429/Retry-After, deadline, token stats, fail closed
cache.py       optional on-disk answer cache (MELLUM_CACHE=<dir>) so dev re-runs cost no tokens
docs_index.py  deterministic docs reader: which hosts / zones / IP blocks the repo's docs call internal or public
grouping.py    turns ASK candidates into as few questions as possible (dedupe by value, group by line template)
prompts.py     builds the batched prompt (file, section, nearby lines, evidence, docs snippets) and parses answers
decide.py      the driver and the gateway detector 'pre_mellum'
"""
