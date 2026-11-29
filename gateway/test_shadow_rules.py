"""The user's rules (gateway/rules.py, written by the IDE plugin) applied by the shadow copy (shadow.py).

    python3 -m unittest discover -s gateway -p 'test_shadow_rules.py' -v
"""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_TMP = tempfile.TemporaryDirectory()
if "shadow" not in sys.modules:
    os.environ["MPG_CACHE"] = str(Path(_TMP.name) / "cache")  # before shadow.py reads it
sys.path.insert(0, str(Path(__file__).parent))

import shadow  # noqa: E402
from rules import Rules  # noqa: E402

PASSWORD = "hunter2xyz"                 # the regex detector finds it (password: ...)
HOST = "db7.intra.acme-corp.net"        # the detector does not: the user marks it
AWS = "AKIAIOSFODNN7EXAMPLQ"            # a hard-coded token format: the user can still allowlist it


class ShadowRulesTest(unittest.TestCase):
    counter = 0

    def setUp(self):
        # Rules read MPG_CACHE at call time, shadow.py at import: make them agree whatever module set it first.
        patcher = mock.patch.dict(os.environ, {"MPG_CACHE": str(shadow.CACHE)})
        patcher.start()
        self.addCleanup(patcher.stop)
        ShadowRulesTest.counter += 1
        self.repo = Path(_TMP.name) / f"repo{ShadowRulesTest.counter}"
        (self.repo / "config").mkdir(parents=True)
        (self.repo / "config/app.yaml").write_text(f"db:\n  password: {PASSWORD}\n  host: {HOST}\n")
        (self.repo / "README.md").write_text(f"Connect to {HOST} (port 5432); key {AWS}\n")
        (self.repo / "deploy.sh").write_text(f'ssh admin@{HOST}\nexport AWS_KEY="{AWS}"\n')
        self.rules = Rules.for_project(self.repo)

    def files(self, ws):
        return {p: (ws.shadow / p).read_text() for p in ("config/app.yaml", "README.md", "deploy.sh")}

    def test_no_rules_file_is_unchanged_behaviour(self):
        ws = shadow.Workspace(str(self.repo))
        ws.build()
        self.assertFalse(self.rules.path.exists())
        f = self.files(ws)
        self.assertNotIn(PASSWORD, f["config/app.yaml"])
        self.assertIn(HOST, f["config/app.yaml"])           # the detector does not flag it
        self.assertNotIn(AWS, f["deploy.sh"])

    def test_user_secret_masked_in_every_file_and_allowlisted_value_kept(self):
        self.rules.add_secret(HOST)
        self.rules.add_not_secret(AWS)
        ws = shadow.Workspace(str(self.repo))
        stats = ws.build()
        f = self.files(ws)
        for rel, text in f.items():
            self.assertNotIn(HOST, text, rel)
        ph = {v: k for k, v in ws.mapping.items()}[HOST]
        self.assertIn(f"host: {ph}\n", f["config/app.yaml"])
        self.assertIn(f"Connect to {ph} (port", f["README.md"])
        self.assertIn(f"ssh admin@{ph}\n", f["deploy.sh"])
        self.assertIn(AWS, f["deploy.sh"])                  # allowlisted: sent as is
        self.assertIn(AWS, f["README.md"])
        self.assertNotIn(AWS, ws.mapping.values())
        self.assertNotIn(PASSWORD, f["config/app.yaml"])    # other detector findings still masked
        self.assertEqual(stats["occurrences"], 4)           # 3 × host + password
        # Restoring the shadow gives the real files back, byte for byte.
        for rel, text in f.items():
            self.assertEqual(ws.restore(text), (self.repo / rel).read_text())
        # The line structure is untouched.
        self.assertEqual(f["config/app.yaml"].count("\n"), 3)

    def test_rules_change_during_session_applied_at_sync(self):
        ws = shadow.Workspace(str(self.repo))
        ws.build()
        aws_ph = {v: k for k, v in ws.mapping.items()}[AWS]
        self.assertIn(aws_ph, (ws.shadow / "deploy.sh").read_text())
        # The agent edits a file during the turn; meanwhile the user marks values in the IDE.
        app = ws.shadow / "config/app.yaml"
        app.write_text(app.read_text() + "  port: 5432\n")
        self.rules.add_secret(HOST)
        self.rules.add_not_secret(AWS)
        report = ws.sync()
        self.assertEqual(report["edited"], ["config/app.yaml"])
        self.assertEqual(report["skipped"], [])
        self.assertEqual((self.repo / "config/app.yaml").read_text(),
                         f"db:\n  password: {PASSWORD}\n  host: {HOST}\n  port: 5432\n")
        f = self.files(ws)
        for rel, text in f.items():
            self.assertNotIn(HOST, text, rel)               # newly marked: masked in the copy now
        self.assertIn(AWS, f["deploy.sh"])                  # newly allowlisted: the copy shows the value
        self.assertEqual(ws.mapping[aws_ph], AWS)           # the old placeholder still restores
        self.assertEqual(ws.restore(f"key {aws_ph}"), f"key {AWS}")
        saved = json.loads(ws.map_path.read_text())
        self.assertIn(HOST, saved.values())
        # The rewrite is not mistaken for an agent edit: the next turn syncs nothing, the real repo is intact.
        self.assertEqual(ws.sync(), {"edited": [], "created": [], "deleted": [], "skipped": []})
        self.assertEqual((self.repo / "README.md").read_text(), f"Connect to {HOST} (port 5432); key {AWS}\n")
        self.assertEqual((self.repo / "deploy.sh").read_text(), f'ssh admin@{HOST}\nexport AWS_KEY="{AWS}"\n')

    def test_value_marked_during_a_conflict_is_masked_in_the_conflicting_file_too(self):
        ws = shadow.Workspace(str(self.repo))
        ws.build()
        app = ws.shadow / "config/app.yaml"
        app.write_text(app.read_text() + "  # TODO\n")                    # the agent edits the file ...
        real = self.repo / "config/app.yaml"
        real.write_text(real.read_text() + "  port: 5432\n")             # ... and so does the user
        self.rules.add_secret(HOST)
        report = ws.sync()
        conflict = [("config/app.yaml", "changed in the real repo during the turn")]
        self.assertEqual(report["skipped"], conflict)
        self.assertNotIn(HOST, app.read_text())
        self.assertTrue(app.read_text().endswith("  # TODO\n"))           # the agent's edit is kept
        self.assertNotIn(HOST, (ws.shadow / "README.md").read_text())
        self.assertEqual(ws.sync()["skipped"], conflict)                   # still reported, still masked
        self.assertNotIn(HOST, app.read_text())
        self.assertEqual(real.read_text(), f"db:\n  password: {PASSWORD}\n  host: {HOST}\n  port: 5432\n")

    def test_value_taken_off_the_allowlist_is_masked_again(self):
        self.rules.add_not_secret(AWS)
        ws = shadow.Workspace(str(self.repo))
        ws.build()
        self.assertIn(AWS, (ws.shadow / "deploy.sh").read_text())
        self.assertTrue(self.rules.remove(value=AWS))                       # Remove in the tool window
        self.assertEqual(ws.sync(), {"edited": [], "created": [], "deleted": [], "skipped": []})
        f = self.files(ws)
        for rel, text in f.items():
            self.assertNotIn(AWS, text, rel)
            self.assertEqual(ws.restore(text), (self.repo / rel).read_text())
        self.assertEqual(ws.sync(), {"edited": [], "created": [], "deleted": [], "skipped": []})

    def test_value_found_in_one_file_is_masked_in_every_file(self):
        (self.repo / "config.env").write_text(f"DB_PASSWORD={PASSWORD}\n")
        (self.repo / "app.py").write_text(f"password = {PASSWORD}\n")       # the detector alone skips it here
        ws = shadow.Workspace(str(self.repo))
        ws.build()
        self.assertFalse(self.rules.path.exists())
        ph = {v: k for k, v in ws.mapping.items()}[PASSWORD]
        self.assertEqual((ws.shadow / "app.py").read_text(), f"password = {ph}\n")
        # ... unless the user allowlisted it
        self.rules.add_not_secret(PASSWORD)
        ws2 = shadow.Workspace(str(self.repo))
        ws2.build()
        self.assertIn(PASSWORD, (ws2.shadow / "app.py").read_text())
        self.assertIn(PASSWORD, (ws2.shadow / "config.env").read_text())

    def test_multi_line_detector_span_is_masked_per_line_with_user_secrets(self):
        (self.repo / "key.txt").write_text("BEGIN\npassphrase corp-signing-pass-77\nEND\n")

        def multi_line(repo, files):
            return {rel: [(t.index("BEGIN"), t.index("END") + 3)] for rel, t in files.items() if "BEGIN\n" in t}

        self.rules.add_secret("corp-signing-pass-77")
        with mock.patch.dict(shadow.detectors.REGISTRY, {"ml": multi_line}), mock.patch.object(shadow, "DETECTOR", "ml"):
            ws = shadow.Workspace(str(self.repo))
            ws.build()
        text = (ws.shadow / "key.txt").read_text()
        self.assertNotIn("corp-signing-pass-77", text)
        self.assertEqual(text.count("\n"), 3)
        self.assertEqual(ws.restore(text), (self.repo / "key.txt").read_text())

    def test_mapping_with_a_non_utf8_value_still_loads(self):
        (self.repo / "latin.env").write_bytes(b"DB_PASSWORD=s3cr\xe4tpass99\n")
        ws = shadow.Workspace(str(self.repo))
        ws.build()
        self.assertIn(b"\xe4", ws.map_path.read_bytes())
        values = set(shadow.Workspace(str(self.repo)).load_mapping().values())
        self.assertIn("s3cr\udce4tpass99", values)
        self.assertIn(PASSWORD, values)

    def test_sync_without_rule_change_does_not_touch_the_copy(self):
        self.rules.add_secret(HOST)
        ws = shadow.Workspace(str(self.repo))
        ws.build()
        before = self.files(ws)
        mtimes = {p: (ws.shadow / p).stat().st_mtime_ns for p in before}
        self.assertEqual(ws.sync(), {"edited": [], "created": [], "deleted": [], "skipped": []})
        self.assertEqual({p: (ws.shadow / p).stat().st_mtime_ns for p in before}, mtimes)


if __name__ == "__main__":
    unittest.main()
