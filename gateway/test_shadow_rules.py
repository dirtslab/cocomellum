"""The shadow copy (shadow.py): what build() copies and masks, how sync() writes back, mask_text(), and the
user's rules (gateway/rules.py, written by the IDE plugin) applied to the copy.

    cd gateway && MPG_DETECTOR=regex python3 -m unittest test_shadow_rules -v
"""

import json
import os
import stat
import subprocess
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
NOTHING = {"edited": [], "created": [], "deleted": [], "skipped": [], "errors": []}  # sync() with nothing to do


class ShadowRulesTest(unittest.TestCase):
    counter = 0

    def setUp(self):
        # Rules read MPG_CACHE at call time, shadow.py at import: make them agree whatever module set it first.
        patcher = mock.patch.dict(os.environ, {"MPG_CACHE": str(shadow.CACHE)})
        patcher.start()
        self.addCleanup(patcher.stop)
        detector = mock.patch.object(shadow, "DETECTOR", "regex")  # these tests know what regex finds
        detector.start()
        self.addCleanup(detector.stop)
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
        self.assertEqual(ws.sync(), NOTHING)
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
        self.assertEqual(ws.sync(), NOTHING)
        f = self.files(ws)
        for rel, text in f.items():
            self.assertNotIn(AWS, text, rel)
            self.assertEqual(ws.restore(text), (self.repo / rel).read_text())
        self.assertEqual(ws.sync(), NOTHING)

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
        self.assertEqual(ws.sync(), NOTHING)
        self.assertEqual({p: (ws.shadow / p).stat().st_mtime_ns for p in before}, mtimes)


class ShadowTestCase(unittest.TestCase):
    """A fresh repo per test under the module's temp dir, with rules and shadow agreeing on MPG_CACHE."""

    counter = 0

    def setUp(self):
        patcher = mock.patch.dict(os.environ, {"MPG_CACHE": str(shadow.CACHE)})
        patcher.start()
        self.addCleanup(patcher.stop)
        ShadowTestCase.counter += 1
        self.base = Path(_TMP.name) / f"case{ShadowTestCase.counter}"
        self.repo = self.base / "repo"
        self.repo.mkdir(parents=True)
        (self.repo / "cfg.yaml").write_text(f"password: {PASSWORD}\n")
        self.rules = Rules.for_project(self.repo)

    def build(self):
        ws = shadow.Workspace(str(self.repo))
        ws.build()
        return ws

    def ph(self, ws, value):
        return {v: k for k, v in ws.mapping.items()}[value]


class BuildTest(ShadowTestCase):
    def test_skipped_dirs_symlinks_and_large_files_are_not_copied(self):
        (self.repo / ".git").mkdir()
        (self.repo / ".git/config").write_text("url = https://bob:gitpass123@host/x\n")
        (self.repo / "node_modules/pkg").mkdir(parents=True)
        (self.repo / "node_modules/pkg/index.js").write_text("x\n")
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "private.txt").write_text("not part of the repo\n")
        (self.repo / "linked_dir").symlink_to(outside)
        (self.repo / "linked_file").symlink_to(outside / "private.txt")
        (self.repo / "big.bin").write_bytes(b"x" * 101)
        with mock.patch.object(shadow, "MAX_BYTES", 100):
            ws = self.build()
        copied = sorted(str(p.relative_to(ws.shadow)) for p in ws.shadow.rglob("*"))
        self.assertEqual(copied, ["cfg.yaml"])
        self.assertEqual(ws.stats["skipped"], {"links": 2, "large": 1, "unreadable": 0})

    def test_project_without_copyable_files_builds_an_empty_copy(self):
        (self.repo / "cfg.yaml").unlink()
        ws = self.build()
        self.assertTrue(ws.shadow.is_dir())
        self.assertEqual(list(ws.shadow.iterdir()), [])
        self.assertEqual(ws.stats["files"], 0)
        self.assertEqual(ws.sync(), NOTHING)

    @unittest.skipIf(os.geteuid() == 0, "root reads every file")
    def test_unreadable_file_is_skipped_and_counted(self):
        locked = self.repo / "locked.db"
        locked.write_text("data\n")
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o600)
        ws = self.build()
        self.assertFalse((ws.shadow / "locked.db").exists())
        self.assertTrue((ws.shadow / "cfg.yaml").exists())
        self.assertEqual(ws.stats["skipped"]["unreadable"], 1)
        # The agent can't overwrite it through a file of the same name either.
        (ws.shadow / "locked.db").write_text("agent\n")
        self.assertEqual(ws.sync()["skipped"], [("locked.db", "exists in the real repo but was not in the shadow copy")])

    def test_map_and_copy_are_private(self):
        ws = self.build()
        self.assertEqual(stat.S_IMODE(ws.map_path.stat().st_mode), 0o600)
        for d in (ws.map_path.parent, ws.shadow.parent, ws.shadow):
            self.assertEqual(stat.S_IMODE(d.stat().st_mode) & 0o077, 0, d)

    def test_placeholder_numbers_stay_stable_across_rebuilds(self):
        ws = self.build()
        before = dict(ws.mapping)
        (self.repo / "a.env").write_text("DB_PASSWORD=another-pass-42\n")
        ws2 = self.build()
        self.assertEqual({k: ws2.mapping[k] for k in before}, before)
        self.assertEqual((ws2.shadow / "cfg.yaml").read_text(), (ws.shadow / "cfg.yaml").read_text())
        self.assertIn("another-pass-42", ws2.mapping.values())

    def test_workspace_holding_the_cache_is_refused(self):
        with self.assertRaises(ValueError):
            shadow.Workspace(str(shadow.CACHE.parent)).build()

    def test_mode_and_line_endings_survive_build_and_sync(self):
        script = self.repo / "run.sh"
        script.write_bytes(f"#!/bin/sh\r\nPASSWORD={PASSWORD}\r\n".encode())
        script.chmod(0o750)
        ws = self.build()
        copy = ws.shadow / "run.sh"
        self.assertEqual(stat.S_IMODE(copy.stat().st_mode), 0o750)
        self.assertNotIn(PASSWORD.encode(), copy.read_bytes())
        copy.write_bytes(copy.read_bytes() + b"echo done\r\n")
        self.assertEqual(ws.sync()["edited"], ["run.sh"])
        self.assertEqual(script.read_bytes(), f"#!/bin/sh\r\nPASSWORD={PASSWORD}\r\necho done\r\n".encode())
        self.assertEqual(stat.S_IMODE(script.stat().st_mode), 0o750)

    def test_corrupt_rules_file_makes_build_fail(self):
        self.rules.path.parent.mkdir(parents=True, exist_ok=True)
        self.rules.path.write_text("{broken")
        ws = shadow.Workspace(str(self.repo))
        with self.assertRaises(ValueError):
            ws.build()
        self.assertFalse(ws.shadow.exists())

    def test_cache_dir_is_the_rules_one_even_for_an_empty_mpg_cache(self):
        code = "import rules, shadow; print(shadow.CACHE == rules.cache_dir() == rules.Path.home() / '.cache/mpg')"
        env = dict(os.environ, MPG_CACHE="", MPG_DETECTOR="regex")
        out = subprocess.run([sys.executable, "-c", code], cwd=Path(__file__).parent, env=env,
                             capture_output=True, text=True, check=True)
        self.assertEqual(out.stdout.strip(), "True")


class LiteralPlaceholderTest(ShadowTestCase):
    """Placeholder-looking text that is already in the real files is ordinary text, never a real value."""

    def setUp(self):
        super().setUp()
        self.assertEqual(self.build().mapping, {"<SECRET_1>": PASSWORD})  # so a literal <SECRET_1> means something

    def test_literal_placeholder_in_a_real_file_is_kept_when_the_agent_edits_it(self):
        readme = self.repo / "README.md"
        readme.write_text('mapping.json looks like {"<SECRET_1>": "x"}\n')
        self.rules.add_not_secret("<SECRET_1>")  # allowlisting the literal must not expose it either
        ws = self.build()
        self.assertEqual(ws.mapping[self.ph(ws, "<SECRET_1>")], "<SECRET_1>")
        copy = ws.shadow / "README.md"
        self.assertEqual(ws.restore(copy.read_text()), readme.read_text())
        copy.write_text(copy.read_text() + "more docs\n")
        self.assertEqual(ws.sync()["edited"], ["README.md"])
        self.assertEqual(readme.read_text(), 'mapping.json looks like {"<SECRET_1>": "x"}\nmore docs\n')
        self.assertNotIn(PASSWORD, readme.read_text())

    def test_allowlisting_the_literal_during_the_session_keeps_it_masked(self):
        readme = self.repo / "README.md"
        readme.write_text("see <SECRET_1>\n")
        ws = self.build()
        self.rules.add_not_secret("<SECRET_1>")
        ws.sync()
        copy = ws.shadow / "README.md"
        copy.write_text(copy.read_text() + "edit\n")
        self.assertEqual(ws.sync()["edited"], ["README.md"])
        self.assertEqual(readme.read_text(), "see <SECRET_1>\nedit\n")

    def test_allowlisting_a_value_that_holds_a_literal_keeps_the_literal_masked(self):
        readme = self.repo / "README.md"
        readme.write_text("key abcd-key-77<SECRET_1>\n")
        self.rules.add_secret("abcd-key-77")
        ws = self.build()
        merged = "abcd-key-77<SECRET_1>"  # the user secret touches the literal: one value, one placeholder
        self.assertIn(merged, ws.mapping.values())
        self.rules.add_not_secret(merged)
        ws.sync()
        copy = ws.shadow / "README.md"
        copy.write_text(copy.read_text() + "edit\n")
        self.assertEqual(ws.sync()["edited"], ["README.md"])
        self.assertEqual(readme.read_text(), "key abcd-key-77<SECRET_1>\nedit\n")
        self.assertNotIn(PASSWORD, readme.read_text())

    def test_templates_and_unknown_numbers_in_real_files_do_not_block_sync(self):
        (self.repo / "docs.md").write_text("export TOKEN=<SECRET_TOKEN>\nx = <SECRET_999>\ny = <SECRET_\nz = <SECRET_12\n")
        ws = self.build()
        copy = ws.shadow / "docs.md"
        copy.write_text(copy.read_text() + "edit\n")
        report = ws.sync()
        self.assertEqual(report["skipped"], [])
        self.assertEqual(report["edited"], ["docs.md"])
        self.assertEqual((self.repo / "docs.md").read_text(),
                         "export TOKEN=<SECRET_TOKEN>\nx = <SECRET_999>\ny = <SECRET_\nz = <SECRET_12\nedit\n")

    def test_placeholder_broken_by_the_agent_is_still_refused(self):
        ws = self.build()
        ph = self.ph(ws, PASSWORD)
        copy = ws.shadow / "cfg.yaml"
        copy.write_text(f"password: {ph[:-1]}\n")  # lost its ">": writing it back would lose the password
        self.assertEqual(ws.sync()["skipped"], [("cfg.yaml", "a damaged placeholder (<SECRET_ and a number "
                                                             "without the closing >)")])
        self.assertEqual((self.repo / "cfg.yaml").read_text(), f"password: {PASSWORD}\n")


class SyncRobustnessTest(ShadowTestCase):
    def test_write_through_a_symlinked_directory_is_refused(self):
        outside = self.base / "outside"
        outside.mkdir()
        (self.repo / "shared").symlink_to(outside)
        ws = self.build()
        self.assertEqual(ws.stats["skipped"]["links"], 1)
        (ws.shadow / "shared").mkdir()
        (ws.shadow / "shared/planted.sh").write_text("echo pwned\n")
        report = ws.sync()
        self.assertEqual(report["errors"], ["shared/planted.sh: path goes through a symlink"])
        self.assertEqual(report["created"], [])
        self.assertFalse((outside / "planted.sh").exists())

    def test_delete_through_a_directory_replaced_by_a_symlink_is_refused(self):
        (self.repo / "sub").mkdir()
        (self.repo / "sub/a.txt").write_text("keep\n")
        ws = self.build()
        moved = self.base / "elsewhere"
        (self.repo / "sub").rename(moved)
        (self.repo / "sub").symlink_to(moved)
        (ws.shadow / "sub/a.txt").unlink()
        report = ws.sync()
        self.assertEqual(report["errors"], ["sub/a.txt: path goes through a symlink"])
        self.assertTrue((moved / "a.txt").exists())

    @unittest.skipIf(os.geteuid() == 0, "root writes everywhere")
    def test_write_error_is_reported_and_the_other_files_still_sync(self):
        (self.repo / "ro").mkdir()
        (self.repo / "ro/z.txt").write_text("z\n")
        (self.repo / "a.txt").write_text("a\n")
        ws = self.build()
        (self.repo / "ro").chmod(0o555)
        self.addCleanup((self.repo / "ro").chmod, 0o755)
        (ws.shadow / "ro/z.txt").write_text("z2\n")
        (ws.shadow / "a.txt").write_text("a2\n")
        report = ws.sync()
        self.assertEqual(report["edited"], ["a.txt"])
        self.assertEqual(report["errors"], ["ro/z.txt: Permission denied"])
        self.assertEqual((self.repo / "a.txt").read_text(), "a2\n")
        self.assertEqual((self.repo / "ro/z.txt").read_text(), "z\n")
        (self.repo / "ro").chmod(0o755)
        self.assertEqual(ws.sync()["edited"], ["ro/z.txt"])  # not in the snapshot yet: retried

    def test_failed_replace_leaves_no_temp_file_in_the_repo(self):
        (self.repo / "a.txt").write_text("a\n")
        ws = self.build()
        (ws.shadow / "a.txt").write_text("a2\n")
        with mock.patch.object(shadow.os, "replace", side_effect=OSError(28, "No space left on device")):
            report = ws.sync()
        self.assertEqual(report["errors"], ["a.txt: No space left on device"])
        self.assertEqual(sorted(p.name for p in self.repo.iterdir()), ["a.txt", "cfg.yaml"])

    def test_corrupt_rules_file_is_reported_after_the_edits_are_written(self):
        (self.repo / "a.txt").write_text("hello\n")
        ws = self.build()
        (ws.shadow / "a.txt").write_text("hello edited\n")
        self.rules.path.parent.mkdir(parents=True, exist_ok=True)
        self.rules.path.write_text("{broken")
        report = ws.sync()
        self.assertEqual(report["edited"], ["a.txt"])
        self.assertEqual(len(report["errors"]), 1)
        self.assertIn("user rules", report["errors"][0])
        self.assertEqual((self.repo / "a.txt").read_text(), "hello edited\n")
        self.rules.path.unlink()
        self.rules.add_secret(HOST)
        (self.repo / "hosts.txt").write_text(f"{HOST}\n")
        self.assertEqual(ws.sync()["errors"], [])  # the next sync applies the rules again


class MaskTextTest(ShadowTestCase):
    def test_prompt_is_masked_like_a_file_and_the_mapping_saved(self):
        self.rules.add_secret(HOST)
        self.rules.add_not_secret(AWS)
        ws = self.build()
        prompt = f"use {PASSWORD} on {HOST}, keep {AWS}; the doc says <SECRET_1>; token: newtoken-777x"
        masked, n = ws.mask_text(prompt)
        for value in (PASSWORD, HOST, "newtoken-777x"):
            self.assertNotIn(value, masked)
        self.assertIn(AWS, masked)
        self.assertIn(f"use {self.ph(ws, PASSWORD)} on", masked)  # the placeholder the copy already uses
        self.assertEqual(n, 4)  # password, host, new token, literal <SECRET_1>
        self.assertEqual(ws.restore(masked), prompt)
        saved = shadow.Workspace(str(self.repo)).load_mapping()
        self.assertIn("newtoken-777x", saved.values())
        self.assertIn("<SECRET_1>", saved.values())

    def test_failed_save_keeps_the_mapping_as_saved(self):
        ws = self.build()
        before = dict(ws.mapping)
        with mock.patch.object(ws, "_save_mapping", side_effect=OSError(28, "No space left on device")):
            with self.assertRaises(OSError):
                ws.mask_text("token: newtoken-777x")
        self.assertEqual(ws.mapping, before)  # no placeholder that only this process knows

    def test_detector_failure_raises(self):
        ws = self.build()

        def broken(repo, files):
            raise RuntimeError("detector down")

        with mock.patch.dict(shadow.detectors.REGISTRY, {"broken": broken}), \
                mock.patch.object(shadow, "DETECTOR", "broken"):
            with self.assertRaises(RuntimeError):
                ws.mask_text("password: whatever-123")


if __name__ == "__main__":
    unittest.main()
