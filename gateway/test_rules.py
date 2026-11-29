"""Tests for gateway/rules.py (per-project user rules shared by the IDE plugin and both gateways).

    cd gateway && python3 -m unittest test_rules -v
"""

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import rules  # noqa: E402


class RulesTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self._old_cache = os.environ.get("MPG_CACHE")
        os.environ["MPG_CACHE"] = str(self.tmp / "cache")  # rules reads it at call time
        self.project = self.tmp / "proj"
        self.project.mkdir()
        rules.Rules._instances.clear()

    def tearDown(self):
        if self._old_cache is None:
            os.environ.pop("MPG_CACHE", None)
        else:
            os.environ["MPG_CACHE"] = self._old_cache
        rules.Rules._instances.clear()
        self._tmp.cleanup()

    def r(self):
        return rules.Rules.for_project(self.project)


class TestNaming(RulesTestCase):
    def test_path_uses_shadow_tag_and_cache_at_call_time(self):
        import hashlib
        real = os.path.realpath(self.project)
        tag = f"proj-{hashlib.sha256(real.encode()).hexdigest()[:10]}"
        self.assertEqual(rules.rules_path(self.project), self.tmp / "cache" / "rules" / f"{tag}.json")
        os.environ["MPG_CACHE"] = str(self.tmp / "other")
        self.assertEqual(rules.rules_path(self.project).parent, self.tmp / "other" / "rules")

    def test_symlinked_project_shares_rules(self):
        link = self.tmp / "link"
        link.symlink_to(self.project)
        self.assertIs(rules.Rules.for_project(link), self.r())

    def test_root_name(self):
        self.assertTrue(rules.rules_path("/").name.startswith("root-"))

    def test_empty_mpg_cache_means_the_default(self):
        os.environ["MPG_CACHE"] = ""
        self.assertEqual(rules.cache_dir(), Path.home() / ".cache/mpg")


class TestValidationAndHints(RulesTestCase):
    def test_refused_values(self):
        for bad in ["", "   ", "abc", "two\nlines", "carriage\rreturn", "crlf\r\nvalue",
                    "<SECRET_12>", "x<SECRET_3>y", "<GATEWAY_SECRET>"]:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    rules.validate_secret(bad)
                with self.assertRaises(ValueError):
                    self.r().add_secret(bad)
        self.assertEqual(self.r().secrets, [])
        self.assertFalse(rules.rules_path(self.project).exists())

    def test_accepted_values(self):
        for ok in ["abcd", "db-internal.corp", "<SECRET_>", "pässwörd😀"]:
            rules.validate_secret(ok)

    def test_hint_never_contains_the_value(self):
        for v in ["abcd", "abcdefg", "abcdefgh", "sk_live_" + "x" * 30, "😀😀😀😀😀😀😀😀"]:
            h = rules.hint(v)
            self.assertNotIn(v, h)
            self.assertIn(f"{len(v)} chars", h)
        self.assertEqual(rules.hint("abcdefgh"), "abc…, 8 chars")
        self.assertEqual(rules.hint("short"), "5 chars")

    def test_not_secret_accepts_any_format(self):
        aws = "AKIA" + "Q" * 16
        r = self.r()
        r.add_not_secret(aws)
        r.add_not_secret("ab")  # short values are fine for the allowlist
        self.assertTrue(r.is_allowlisted(aws))
        self.assertTrue(r.is_allowlisted("ab"))
        with self.assertRaises(ValueError):
            r.add_not_secret("")


class TestApply(RulesTestCase):
    def test_no_rules_file_only_merges(self):
        text = "a=0123456789 b=abcdefghij"
        spans = [(2, 12), (5, 8), (15, 25)]
        self.assertEqual(self.r().apply(text, spans), [(2, 12), (15, 25)])
        self.assertFalse(rules.rules_path(self.project).exists())

    def test_allowlist_drops_detector_spans(self):
        text = 'token = "not-really-secret-1234"\nkey = "real-secret-value-99"\n'
        s1 = text.index("not-really")
        s2 = text.index("real-secret")
        spans = [(s1, s1 + len("not-really-secret-1234")), (s2, s2 + len("real-secret-value-99"))]
        r = self.r()
        r.add_not_secret("not-really-secret-1234")
        self.assertEqual(r.apply(text, spans), [spans[1]])
        # the allowlist stores only hash + hint, never the value
        raw = rules.rules_path(self.project).read_text()
        self.assertNotIn("not-really-secret-1234", raw)

    def test_allowlist_matches_exact_text_only(self):
        text = "x=secretvalue123"
        r = self.r()
        r.add_not_secret("secretvalue12")
        self.assertEqual(r.apply(text, [(2, 16)]), [(2, 16)])

    def test_user_secret_masked_everywhere_including_overlaps(self):
        r = self.r()
        r.add_secret("abab")
        text = "ababab x abab"
        # "abab" at 0, 2 (overlapping) and 9 → union (0,6) and (9,13)
        self.assertEqual(r.secret_occurrences(text), [(0, 6), (9, 13)])
        self.assertEqual(r.apply(text, []), [(0, 6), (9, 13)])

    def test_user_secret_merges_with_detector_spans(self):
        r = self.r()
        r.add_secret("db-internal.corp")
        text = "host: db-internal.corp\nurl: https://u:pw12345@db-internal.corp/x\n"
        pw = text.index("pw12345")
        out = r.apply(text, [(pw, pw + 7)])
        h1 = text.index("db-internal.corp")
        h2 = text.index("db-internal.corp", h1 + 1)
        # the password span and the second hostname are separated by "@" (…pw12345@db-…): not merged
        self.assertEqual(out, [(h1, h1 + 16), (pw, pw + 7), (h2, h2 + 16)])

    def test_longest_secret_wins_inside_union(self):
        r = self.r()
        r.add_secret("corp")
        r.add_secret("db.corp.internal")
        text = "db.corp.internal and corp"
        self.assertEqual(r.apply(text, []), [(0, 16), (21, 25)])

    def test_latest_action_wins(self):
        v = "maybe-secret-1234"
        text = f"x = {v}"
        span = [(4, 4 + len(v))]
        r = self.r()
        r.add_secret(v)
        r.add_not_secret(v)
        self.assertEqual(r.secrets, [])
        self.assertTrue(r.is_allowlisted(v))
        self.assertEqual(r.apply(text, span), [])
        r.add_secret(v)
        self.assertEqual(r.secrets, [v])
        self.assertFalse(r.is_allowlisted(v))
        self.assertEqual(r.apply(text, span), span)

    def test_user_secret_beats_allowlist_in_a_hand_edited_file(self):
        v = "both-lists-value"
        path = rules.rules_path(self.project)
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({"version": 1, "secrets": [v],
                                    "not_secrets": [{"sha256": rules.sha(v), "hint": "x"}]}))
        self.assertEqual(self.r().apply(f"a {v}", [(2, 2 + len(v))]), [(2, 2 + len(v))])

    def test_remove(self):
        r = self.r()
        r.add_secret("removable-secret")
        r.add_not_secret("removable-fp-value")
        self.assertTrue(r.remove(value="removable-secret"))
        self.assertFalse(r.remove(value="removable-secret"))
        self.assertTrue(r.remove(sha256=rules.sha("removable-fp-value")))
        r.add_secret("by-hash-secret")
        self.assertTrue(r.remove(sha256=rules.sha("by-hash-secret").upper()))
        self.assertEqual((r.secrets, r.not_secrets), ([], {}))

    def test_surrogates_round_trip(self):
        v = "bad\udcffbyte-value"
        r = self.r()
        r.add_secret(v)
        rules.Rules._instances.clear()
        self.assertEqual(self.r().secrets, [v])


class TestSplitLines(unittest.TestCase):
    def test_pieces_between_line_breaks(self):
        text = "a BEGIN\r\nmid\n\nEND\rz"
        s, e = text.index("BEGIN"), text.index("END") + 3
        self.assertEqual([text[a:b] for a, b in rules.split_lines(text, [(s, e), (0, 1)])],
                         ["BEGIN", "mid", "END", "a"])
        self.assertEqual(rules.split_lines("x\ny", [(1, 2)]), [])


class TestFile(RulesTestCase):
    def test_modes_and_format(self):
        r = self.r()
        r.add_secret("db-internal.corp")
        path = rules.rules_path(self.project)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
        lock = path.with_name(path.name + ".lock")
        self.assertEqual(stat.S_IMODE(lock.stat().st_mode), 0o600)
        data = json.loads(path.read_text())
        self.assertEqual(data["version"], 1)
        self.assertEqual(data["project"], os.path.realpath(self.project))
        self.assertEqual(data["secrets"], ["db-internal.corp"])
        self.assertEqual(data["not_secrets"], [])
        self.assertEqual([p.name for p in path.parent.iterdir() if p.name.endswith(".tmp")], [])

    def test_reload_on_external_change(self):
        r = self.r()
        r.add_secret("first-secret")
        path = rules.rules_path(self.project)
        data = json.loads(path.read_text())
        data["secrets"].append("added-by-other-process")
        path.write_text(json.dumps(data))
        st = path.stat()
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))
        self.assertEqual(r.secrets, ["first-secret", "added-by-other-process"])
        path.unlink()
        self.assertEqual(r.secrets, [])
        self.assertEqual(r.apply("first-secret", []), [])

    def test_corrupt_file_fails_closed(self):
        path = rules.rules_path(self.project)
        path.parent.mkdir(parents=True)
        path.write_text("{not json")
        with self.assertRaises(ValueError):
            self.r().apply("text", [])

    def write_rules(self, data):
        path = rules.rules_path(self.project)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data))

    def test_malformed_lists_fail_closed(self):
        for data in ({"version": 1, "secrets": "abcd"},                       # not a list: not 4 secrets a/b/c/d
                     {"version": 1, "not_secrets": {"sha256": "x"}},
                     {"version": 2, "secrets": ["valid-secret"]},             # a format this gateway can't read
                     {"version": 1, "secrets": ["ab"]},                       # too short: would mask half the file
                     {"version": 1, "secrets": ["two\nlines"]},
                     {"version": 1, "secrets": ["<SECRET_3>"]},
                     {"version": 1, "secrets": [42]}):
            with self.subTest(data=data):
                self.write_rules(data)
                rules.Rules._instances.clear()
                with self.assertRaises(ValueError) as cm:
                    self.r().apply("text", [])
                self.assertNotIn("two\nlines", str(cm.exception))

    def test_file_without_version_is_read_as_version_1(self):
        self.write_rules({"secrets": ["valid-secret"], "not_secrets": []})
        self.assertEqual(self.r().secrets, ["valid-secret"])

    def test_concurrent_writers_lose_nothing(self):
        n = 25
        code = (
            "import sys; sys.path.insert(0, sys.argv[1]); import rules\n"
            "r = rules.Rules.for_project(sys.argv[2])\n"
            "for i in range(int(sys.argv[4])):\n"
            "    r.add_secret(f'{sys.argv[3]}-secret-{i:03d}')\n"
            "    r.add_not_secret(f'{sys.argv[3]}-fp-{i:03d}')\n"
        )
        procs = [subprocess.Popen([sys.executable, "-c", code, str(HERE), str(self.project), tag, str(n)],
                                  env=os.environ.copy())
                 for tag in ("alpha", "beta", "gamma")]
        for p in procs:
            self.assertEqual(p.wait(timeout=60), 0)
        r = self.r()
        self.assertEqual(len(r.secrets), 3 * n)
        self.assertEqual(len(r.not_secrets), 3 * n)
        for tag in ("alpha", "beta", "gamma"):
            self.assertIn(f"{tag}-secret-{n - 1:03d}", r.secrets)
            self.assertTrue(r.is_allowlisted(f"{tag}-fp-000"))


if __name__ == "__main__":
    unittest.main()
