"""Step 1 of the gateway: deterministic candidate generation (no model calls).

    from preprocessing.pipeline import candidates     # {rel_path: [Cand(start, end, value, bucket, reasons, ...)]}

rules.py    hand-written lists and classifiers (key names, value shapes, hosts, IPs, PII)
decode.py   base64 / hex / charcodes / JWT decoders
extract.py  per-file scanning: literals + their keys, config lines, URLs, tokens, PEM, PII, prose, folding
pipeline.py repo-level driver: dedupe, repo-wide propagation, detectors 'pre' and 'pre_strict'
"""
