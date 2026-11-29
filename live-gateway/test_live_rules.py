"""The user's rules (gateway/rules.py, written by the IDE plugin) applied by the live gateway's vault.

    cd cocomellum && python3 -m unittest discover -s live-gateway -p 'test_live_rules.py' -v
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

# Before any gateway import: shadow.py reads MPG_CACHE at import time. Never touch the real ~/.cache/mpg.
_CACHE = tempfile.mkdtemp(prefix="mpg-live-rules-")
os.environ.setdefault("MPG_CACHE", _CACHE)
os.environ["MPG_DETECTOR"] = "regex"  # deterministic and offline, whatever the default detector is
os.environ.pop("MELLUM_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(1, str(Path(__file__).resolve().parent.parent / "gateway"))

from live_vault import MASK_ONLY_TOKEN, VaultSet  # noqa: E402
from rules import Rules  # noqa: E402

PASSWORD = "hunter2xyz"                 # the regex detector finds it (password: ...)
HOST = "db7.intra.acme-corp.net"        # the detector does not: the user marks it
AWS = "AKIAIOSFODNN7EXAMPLQ"            # a hard-coded token format: the user can still allowlist it


def tearDownModule():
    shutil.rmtree(_CACHE, ignore_errors=True)


class LiveRulesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(dir=_CACHE))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        patcher = mock.patch.dict(os.environ, {"MPG_CACHE": str(self.tmp / "cache")})  # rules read it per call
        patcher.start()
        self.addCleanup(patcher.stop)
        self.repo = self.tmp / "repo"
        (self.repo / "config").mkdir(parents=True)
        (self.repo / "config/app.yaml").write_text(f"db:\n  password: {PASSWORD}\n  host: {HOST}\n")
        (self.repo / "deploy.sh").write_text(f'export AWS_KEY="{AWS}"\n')
        self.rules = Rules.for_project(self.repo)
        self.vaults = VaultSet(self.tmp / "cache" / "live" / "vaults", detector="regex")

    def vault(self):
        return self.vaults.for_root(self.repo)

    def test_no_rules_file_is_unchanged_behaviour(self):
        v = self.vault()
        masked, _ = v.mask_text(f"key {AWS} host {HOST} password: {PASSWORD}")
        self.assertNotIn(AWS, masked)
        self.assertNotIn(PASSWORD, masked)
        self.assertIn(HOST, masked)
        self.assertFalse(self.rules.path.exists())

    def test_user_marked_value_is_masked_and_restored(self):
        self.rules.add_secret(HOST)
        v = self.vault()
        self.assertIn(HOST, v.mapping().values())           # learned when the vault opened
        masked, used = v.mask_text(f"ping {HOST}; ssh admin@{HOST}")
        self.assertNotIn(HOST, masked)
        self.assertEqual(len(set(used)), 1)
        self.assertEqual(v.restore_text(masked), f"ping {HOST}; ssh admin@{HOST}")
        # Copilot's own system prompt (no detector) and JSON request bodies are covered too.
        body = {"instructions": f"the host is {HOST}",
                "input": [{"role": "user", "content": f"connect to {HOST}"},
                          {"type": "function_call", "arguments": json.dumps({"cmd": f"ping {HOST}"})}]}
        out, _ = v.mask_json(body)
        self.assertNotIn(HOST, json.dumps(out))

    def test_allowlisted_value_not_masked_even_if_learned_earlier(self):
        v = self.vault()
        masked, used = v.mask_text(f'AWS_KEY="{AWS}"')
        self.assertNotIn(AWS, masked)                        # learned before the mark
        ph = used[0]
        self.rules.add_not_secret(AWS)                       # marked while the gateway runs: no restart
        for text in (f'AWS_KEY="{AWS}"', f"the key is {AWS}", f"api_key = {AWS}"):
            masked, used = v.mask_text(text)
            self.assertEqual(masked, text)                   # neither the detector nor the vault masks it
            self.assertEqual(used, [])
        out, _ = v.mask_json({"input": [{"type": "function_call", "arguments": json.dumps({"k": AWS})}]})
        self.assertIn(AWS, json.dumps(out))
        # The placeholder the model already saw still restores.
        self.assertEqual(v.mapping()[ph], AWS)
        self.assertEqual(v.restore_text(f"use {ph}"), f"use {AWS}")
        # Other secrets are still masked.
        masked, _ = v.mask_text(f"password: {PASSWORD}")
        self.assertNotIn(PASSWORD, masked)

    def test_allowlisted_value_is_not_masked_in_its_json_escaped_form_either(self):
        value = 'Zq9r"T4mk\\Lw8x'                           # a quote and a backslash: escaped in JSON
        v = self.vault()
        v.add_values([value])
        escaped = json.dumps(value)[1:-1]
        masked, _ = v.mask_text(f'cat cfg.json -> {{"db": "{escaped}"}}')
        self.assertNotIn(escaped, masked)                    # known value, matched in its escaped form
        self.assertIn(escaped, v.mapping().values())         # ... and stored as a value of its own
        self.rules.add_not_secret(value)
        for text in (f"db pw is {value}", f'cat cfg.json -> {{"db": "{escaped}"}}',
                     f'password: "{escaped}"'):
            self.assertEqual(v.mask_text(text)[0], text)

    def test_rule_changes_after_the_vault_was_created_apply_without_restart(self):
        v = self.vault()
        text = f"host {HOST} and key={AWS!r}"
        self.assertIn(HOST, v.mask_text(text)[0])
        self.rules.add_secret(HOST)
        masked, _ = v.mask_text(text)
        self.assertNotIn(HOST, masked)
        self.assertNotIn(AWS, masked)
        self.rules.add_not_secret(HOST)                      # the latest action wins
        self.rules.add_not_secret(AWS)
        self.assertEqual(v.mask_text(text)[0], text)
        self.rules.add_secret(AWS)                           # and back again
        masked, _ = v.mask_text(text)
        self.assertNotIn(AWS, masked)
        self.assertIn(HOST, masked)

    def test_allowlisted_value_is_never_learned_by_scan_or_requests(self):
        self.rules.add_not_secret(AWS)
        v = self.vault()
        v.scan_repo(self.repo)
        values = v.mapping().values()
        self.assertNotIn(AWS, values)
        self.assertIn(PASSWORD, values)
        v.mask_text(f'AWS_KEY="{AWS}"')
        self.assertNotIn(AWS, v.mapping().values())

    def test_scan_adds_user_secrets_and_allowlist_change_invalidates_scan_cache(self):
        self.rules.add_not_secret(AWS)
        v = self.vault()
        v.scan_repo(self.repo)
        self.assertNotIn(AWS, v.mapping().values())
        self.rules.add_secret(HOST)
        self.rules.remove(value=AWS)
        st = v.scan_repo(self.repo)
        self.assertEqual(st["cached"], 0)                    # the allowlist changed: every file read again
        self.assertIn(AWS, v.mapping().values())             # no longer held back by the allowlist
        self.assertIn(HOST, v.mapping().values())
        self.assertEqual(v.scan_repo(self.repo)["cached"], st["files"])  # unchanged rules: cache used

    def test_no_project_vault_has_no_rules(self):
        self.rules.add_not_secret(AWS)
        fallback = self.vaults.resolve()                     # no project open yet
        self.assertIsNone(fallback.rules)
        self.assertNotIn(AWS, fallback.mask_text(f'AWS_KEY="{AWS}"')[0])

    def test_mask_only_gateway_secret_stays_masked_even_if_allowlisted(self):
        ca = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC"
        self.vaults.add_mask_only([ca])
        self.rules.add_not_secret(ca)
        v = self.vault()
        masked, used = v.mask_text(f"key: {ca}")
        self.assertNotIn(ca, masked)
        self.assertEqual(used, [MASK_ONLY_TOKEN])

    def test_corrupt_rules_file_fails_closed(self):
        v = self.vault()
        self.rules.add_secret(HOST)
        self.rules.path.write_text("{not json")
        with self.assertRaises(ValueError):
            v.mask_text(f"host {HOST}")


if __name__ == "__main__":
    unittest.main()
