"""Tests for gateway/ide_bridge.py, run as a subprocess the way the IntelliJ plugin runs it.

    cd gateway && python3 -m unittest test_ide_bridge -v
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

import rules  # noqa: E402

# Runs the real bridge with extra test detectors in the registry: one that writes to stdout in every way it can,
# one that raises, one that flags the whole text, one that returns spans out of range or reversed, and one whose
# span length is the length of the path it was given.
LAUNCH = f"""
import os, sys
sys.path.insert(0, {str(ROOT / 'starter')!r}); sys.path.insert(0, {str(HERE)!r})
import detectors
def noisy(repo, files):
    print("stray print from a detector")
    sys.stdout.write("stray write\\n"); sys.stdout.flush()
    os.write(1, b"stray fd write\\n")
    return detectors.regex(repo, files)
def boom(repo, files):
    raise RuntimeError("kaboom in the detector")
def whole(repo, files):
    return {{rel: [(0, len(text))] for rel, text in files.items()}}
def wild(repo, files):
    return {{rel: [(-3, 2), (6, 4), (2, 10 ** 9), (5, 5), (0, 4)] for rel in files}}
def where(repo, files):
    return {{rel: [(0, len(rel))] for rel in files}}
detectors.REGISTRY.update(noisy=noisy, boom=boom, whole=whole, wild=wild, where=where)
import ide_bridge
sys.exit(ide_bridge.main())
"""

# A detector module that prints at import time, without a newline: it must not end up in the protocol stream.
LOUD_DETECTORS = """
print("detector: loaded 42 patterns", end="")
def regex(repo, files):
    return {rel: [] for rel in files}
REGISTRY = {"regex": regex}
"""


def u16(s: str) -> int:
    return len(s.encode("utf-16-le", "surrogatepass")) // 2


class Bridge:
    def __init__(self, env, launcher=True, cmd=None):
        cmd = cmd or ([sys.executable, "-c", LAUNCH] if launcher else [str(ROOT / "bin" / "cocomellum-bridge")])
        self.err = tempfile.TemporaryFile()  # a file, not a pipe: a full stderr pipe could block the bridge
        self.p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.err, env=env)
        self.n = 0

    def raw(self, line: bytes) -> dict:
        self.p.stdin.write(line + b"\n")
        self.p.stdin.flush()
        out = self.p.stdout.readline()
        self.last_raw = out
        return json.loads(out)

    def call(self, op, **kw) -> dict:
        self.n += 1
        resp = self.raw(json.dumps({"id": self.n, "op": op, **kw}).encode())
        assert resp["id"] == self.n, resp
        return resp

    def close(self) -> tuple[int, str]:
        """Close stdin (EOF), wait for the exit; (exit code, stderr)."""
        self.p.stdin.close()
        rest = self.p.stdout.read()
        code = self.p.wait(timeout=30)
        self.p.stdout.close()
        assert rest == b"", rest
        self.err.seek(0)
        err = self.err.read().decode("utf-8", "replace")
        self.err.close()
        return code, err

    def kill(self):
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait()
        for f in (self.p.stdin, self.p.stdout, self.err):
            f.close()


class BridgeTestCase(unittest.TestCase):
    detector = "regex"

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.cache = self.tmp / "cache"
        self.project = self.tmp / "proj"
        self.project.mkdir()
        self.env = {**os.environ, "MPG_CACHE": str(self.cache), "MPG_DETECTOR": self.detector}
        for v in ("MELLUM_KEY", "MELLUM_CACHE", "GATEWAY_BUDGET_S"):  # offline, and pre_mellum's own defaults
            self.env.pop(v, None)
        self._old_cache = os.environ.get("MPG_CACHE")
        os.environ["MPG_CACHE"] = str(self.cache)  # this process computes expected rules paths with it
        self.b = Bridge(self.env)

    def tearDown(self):
        self.b.kill()
        if self._old_cache is None:
            os.environ.pop("MPG_CACHE", None)
        else:
            os.environ["MPG_CACHE"] = self._old_cache
        rules.Rules._instances.clear()
        self._tmp.cleanup()

    def scan(self, text, path="app.env", **kw):
        r = self.b.call("scan", project=str(self.project), path=path, text=text, **kw)
        self.assertTrue(r["ok"], r)
        return r

    def texts(self, text, resp):
        """Span texts, cut in UTF-16 units like IntelliJ does."""
        return [(cut16(text, s), s["source"]) for s in resp["spans"]]

    def parts(self, text, span):
        return [(cut16(text, p), p["source"]) for p in span.get("parts", [])]


def cut16(text: str, span: dict) -> str:
    units = text.encode("utf-16-le", "surrogatepass")
    return units[span["start"] * 2:span["end"] * 2].decode("utf-16-le", "surrogatepass")


class TestPreMellum(BridgeTestCase):
    """The team's default detector. No MELLUM_KEY here: it asks nothing and highlights everything step 1 is
    unsure of. It prints a summary line per call, which must go to stderr, not into the protocol."""
    detector = "pre_mellum"

    def test_scan(self):
        text = "db:\n  host: db7.intra.acme-corp.net\n  password: hunter2xyz\n"
        r = self.scan(text, path="config/app.yaml")
        self.assertEqual(sorted(t for t, _ in self.texts(text, r)), ["db7.intra.acme-corp.net", "hunter2xyz"])
        self.assertEqual(self.b.call("hello")["detector"], "pre_mellum")
        code, err = self.b.close()
        self.assertEqual(code, 0)
        self.assertIn("pre_mellum {", err)
        self.assertTrue((self.cache / "mellum-answers").is_dir())  # interactive default: MELLUM_CACHE

    def test_gateway_verdict_shows_in_the_ide(self):
        import verdicts  # a gateway recorded these (same MPG_CACHE, another process)
        verdicts.Verdicts(self.project).record({"db7.intra.acme-corp.net": False}, "mellum")
        text = "db:\n  host: db7.intra.acme-corp.net\n  password: hunter2xyz\n"
        r = self.scan(text, path="config/app.yaml")
        self.assertEqual([t for t, _ in self.texts(text, r)], ["hunter2xyz"])


class TestProtocol(BridgeTestCase):
    def test_hello(self):
        r = self.b.call("hello")
        self.assertEqual(r, {"id": 1, "ok": True, "protocol": 1, "detector": "regex",
                             "detectors": sorted(r["detectors"])})
        self.assertIn("regex", r["detectors"])

    def test_launcher_script(self):
        b = Bridge({**self.env, "MPG_DETECTOR": ""}, launcher=False)
        r = b.call("hello")
        self.assertTrue(r["ok"])
        self.assertEqual(r["detector"], "pre_mellum")  # the default: detector_registry.DEFAULT
        self.assertEqual(b.close()[0], 0)

    def test_scan_finds_password(self):
        text = 'password = "hunter2xyz"\n'
        r = self.scan(text)
        self.assertEqual(self.texts(text, r), [("hunter2xyz", "detector")])
        self.assertEqual(r["rules_path"], str(rules.rules_path(self.project)))

    def test_astral_char_before_secret_gives_utf16_offsets(self):
        prefix = '# 😀 owner: 👩‍💻 𝔘𝔫𝔦𝔠𝔬𝔡𝔢\npassword = "'
        text = prefix + 'hunter2xyz"\n'
        r = self.scan(text)
        self.assertEqual(r["spans"], [{"start": u16(prefix), "end": u16(prefix) + 10, "source": "detector"}])
        self.assertNotEqual(u16(prefix), len(prefix))
        self.assertEqual(self.texts(text, r), [("hunter2xyz", "detector")])

    def test_lone_surrogate_does_not_crash(self):
        # a lone surrogate sent as a JSON escape, as Gson/Java may produce it; it is 1 UTF-16 unit
        line = (b'{"id":7,"op":"scan","project":' + json.dumps(str(self.project)).encode()
                + b',"path":"a.env","text":"\\ud800 x \\udfff\\npassword = \\"hunter2xyz\\"\\n"}')
        r = self.b.raw(line)
        self.assertTrue(r["ok"], r)
        start = u16("\ud800 x \udfff\npassword = \"")
        self.assertEqual(r["spans"], [{"start": start, "end": start + 10, "source": "detector"}])
        # invalid UTF-8 bytes on the wire are survived too
        r = self.b.raw(b'{"id":8,"op":"scan","project":"/x","path":"a.env","text":"\xff\xfe password"}')
        self.assertEqual(r["id"], 8)
        self.assertTrue(self.b.call("hello")["ok"])

    def test_relative_and_absolute_paths(self):
        text = "password = hunter2xyz\n"  # unquoted: an identifier in code files, a value in .env
        self.assertEqual(len(self.scan(text, path="config/.env")["spans"]), 1)
        self.assertEqual(len(self.scan(text, path=str(self.project / "src" / "app.py"))["spans"]), 0)
        self.assertEqual(len(self.scan(text, path=str(self.project / "src" / ".env"))["spans"]), 1)
        self.assertEqual(len(self.scan(text, path="/elsewhere/app.py")["spans"]), 0)

    def test_detector_printing_at_import_does_not_corrupt_protocol(self):
        fake = self.tmp / "loud"
        fake.mkdir()
        (fake / "detectors.py").write_text(LOUD_DETECTORS)
        launch = (f"import sys; sys.path.insert(0, {str(HERE)!r}); import ide_bridge; "
                  f"sys.path.insert(0, {str(fake)!r}); sys.exit(ide_bridge.main())")
        b = Bridge(self.env, cmd=[sys.executable, "-c", launch])
        r = b.call("hello")
        # the fake detectors module, plus the team detectors detector_registry adds to its REGISTRY
        self.assertEqual((r["ok"], r["detectors"]), (True, ["pre", "pre_mellum", "pre_strict", "regex"]))
        code, err = b.close()
        self.assertEqual(code, 0)
        self.assertIn("detector: loaded 42 patterns", err)

    def test_corrupt_rules_file_fails_the_scan(self):
        path = rules.rules_path(self.project)
        path.parent.mkdir(parents=True)
        path.write_text("{not json")
        r = self.b.call("scan", project=str(self.project), path="a.env", text='password = "hunter2xyz"\n')
        self.assertFalse(r["ok"])
        self.assertIn("unreadable", r["error"])
        self.assertNotIn("spans", r)
        self.assertTrue(self.b.call("hello")["ok"])

    def test_bad_lines_answer_ok_false_and_loop_continues(self):
        for line in [b"garbage", b"[1,2]", b"{\"id\":5", b"\"just a string\""]:
            r = self.b.raw(line)
            self.assertEqual(r["ok"], False)
            self.assertIsNone(r["id"])
            self.assertTrue(r["error"])
        r = self.b.raw(b'{"id":"abc","op":"nope"}')
        self.assertEqual(r, {"id": "abc", "ok": False, "error": "unknown op 'nope'"})
        r = self.b.raw(b'{"id":9,"op":"scan","project":"/x"}')
        self.assertEqual((r["id"], r["ok"]), (9, False))
        self.assertTrue(self.b.call("hello")["ok"])

    def test_eof_exits_zero(self):
        self.b.call("hello")
        code, _ = self.b.close()
        self.assertEqual(code, 0)


class TestRules(BridgeTestCase):
    def test_mark_not_secret_removes_span(self):
        text = 'password = "hunter2xyz"\n'
        r = self.b.call("mark_not_secret", project=str(self.project), value="hunter2xyz")
        self.assertEqual(r, {"id": 1, "ok": True})
        self.assertEqual(self.scan(text)["spans"], [])

    def test_mark_not_secret_allowed_for_known_token_format(self):
        aws = "AKIA" + "ABCDEFGHIJKLMNOP"
        text = f"key: {aws}\n"
        self.assertEqual(len(self.scan(text)["spans"]), 1)
        self.assertTrue(self.b.call("mark_not_secret", project=str(self.project), value=aws)["ok"])
        self.assertEqual(self.scan(text)["spans"], [])

    def test_mark_secret_masks_every_occurrence(self):
        text = "host: db-internal.corp\n# see db-internal.corp\nurl = http://db-internal.corp:5432\n"
        self.assertTrue(self.b.call("mark_secret", project=str(self.project), value="db-internal.corp")["ok"])
        r = self.scan(text, path="notes.txt")
        self.assertEqual(self.texts(text, r), [("db-internal.corp", "user")] * 3)

    def test_mark_not_secret_refuses_an_empty_value(self):
        r = self.b.call("mark_not_secret", project=str(self.project), value="")
        self.assertFalse(r["ok"])
        self.assertTrue(r["error"])
        self.assertFalse(rules.rules_path(self.project).exists())

    def test_mark_secret_validation(self):
        for bad in ["", "abc", "two\nlines", "cr\rvalue", "<SECRET_4>"]:
            r = self.b.call("mark_secret", project=str(self.project), value=bad)
            self.assertFalse(r["ok"], bad)
            self.assertTrue(r["error"])
        self.assertFalse(rules.rules_path(self.project).exists())

    def test_user_secret_overrides_detector_source(self):
        text = 'password = "hunter2xyz"\n'
        self.b.call("mark_secret", project=str(self.project), value="hunter2xyz")
        self.assertEqual(self.texts(text, self.scan(text)), [("hunter2xyz", "user")])

    def test_unmark_by_value_and_by_id(self):
        p = str(self.project)
        self.b.call("mark_secret", project=p, value="first-marked-secret")
        self.b.call("mark_not_secret", project=p, value="false-positive-1")
        self.assertEqual(self.b.call("unmark", project=p, value="first-marked-secret")["removed"], True)
        self.assertEqual(self.b.call("unmark", project=p, value="first-marked-secret")["removed"], False)
        lst = self.b.call("list_rules", project=p)
        self.assertEqual(self.b.call("unmark", project=p, sha256=lst["not_secrets"][0]["id"])["removed"], True)
        self.assertFalse(self.b.call("unmark", project=p)["ok"])
        lst = self.b.call("list_rules", project=p)
        self.assertEqual((lst["secrets"], lst["not_secrets"]), ([], []))

    def test_list_rules_never_returns_raw_values(self):
        p = str(self.project)
        secret, fp = "my-very-private-hostname.corp", "AKIAFALSEPOSITIVE0001"
        self.b.call("mark_secret", project=p, value=secret)
        self.b.call("mark_not_secret", project=p, value=fp)
        r = self.b.call("list_rules", project=p)
        self.assertTrue(r["ok"])
        self.assertNotIn(secret.encode(), self.b.last_raw)
        self.assertNotIn(fp.encode(), self.b.last_raw)
        self.assertEqual(r["secrets"], [{"id": rules.sha(secret), "hint": rules.hint(secret)}])
        self.assertEqual(r["not_secrets"], [{"id": rules.sha(fp), "hint": rules.hint(fp)}])
        self.assertEqual(r["rules_path"], str(rules.rules_path(p)))

    def test_marks_from_another_process_apply_without_restart(self):
        text = "server: build-runner-07.lan\n"
        self.assertEqual(self.scan(text, path="x.txt")["spans"], [])
        path = self.cache / "rules" / f"{rules.project_tag(self.project)}.json"
        rules.Rules(self.project, path).add_secret("build-runner-07.lan")  # as a second IDE window would
        self.assertEqual(self.texts(text, self.scan(text, path="x.txt")), [("build-runner-07.lan", "user")])


class TestKnownValues(BridgeTestCase):
    detector = "noop"

    def write_known(self):
        tag = rules.project_tag(self.project)
        maps = self.cache / "maps" / f"{tag}.json"
        vault = self.cache / "live" / "vaults" / f"{tag}.json"
        maps.parent.mkdir(parents=True)
        vault.parent.mkdir(parents=True)
        maps.write_text(json.dumps({"<SECRET_1>": "from-the-shadow-map", "<SECRET_2>": "abc",
                                    "<SECRET_3>": "allowlisted-known"}))
        vault.write_text(json.dumps({"<SECRET_1>": "from-the-live-vault", "<SECRET_2>": "line-one\nline-two",
                                     "<SECRET_3>": "marked-by-user"}))

    def test_known_values_show_up(self):
        self.write_known()
        p = str(self.project)
        self.b.call("mark_not_secret", project=p, value="allowlisted-known")
        self.b.call("mark_secret", project=p, value="marked-by-user")
        text = ("a: from-the-shadow-map\nb: from-the-live-vault\nc: abc\nd: allowlisted-known\n"
                "e: line-one\nline-two\nf: marked-by-user\n")
        r = self.scan(text)
        self.assertEqual(self.texts(text, r), [("from-the-shadow-map", "known"), ("from-the-live-vault", "known"),
                                               ("line-one", "known"), ("line-two", "known"),
                                               ("marked-by-user", "user")])

    def test_placeholder_text_in_the_shadow_map_is_not_a_known_value(self):
        # The shadow map keeps literal "<SECRET_N>" text found in real files under a placeholder of its own.
        tag = rules.project_tag(self.project)
        maps = self.cache / "maps" / f"{tag}.json"
        maps.parent.mkdir(parents=True)
        maps.write_text(json.dumps({"<SECRET_1>": "<SECRET_2>", "<SECRET_2>": "real-known-value"}))
        text = "doc: write <SECRET_2> here\nkey: real-known-value\n"
        self.assertEqual(self.texts(text, self.scan(text)), [("real-known-value", "known")])

    def test_unreadable_known_files_are_ignored(self):
        tag = rules.project_tag(self.project)
        maps = self.cache / "maps" / f"{tag}.json"
        maps.parent.mkdir(parents=True)
        maps.write_text("{broken")
        self.assertEqual(self.scan("anything here")["spans"], [])

    def test_shadow_map_with_a_non_utf8_value_keeps_the_other_values(self):
        tag = rules.project_tag(self.project)
        maps = self.cache / "maps" / f"{tag}.json"
        maps.parent.mkdir(parents=True)
        # as shadow._save_mapping writes it: ensure_ascii=False, errors=surrogateescape
        maps.write_bytes(b'{"<SECRET_1>": "s3cr\xe4tpass99", "<SECRET_2>": "Zq9rT4mkLw8x"}')
        text = "db: Zq9rT4mkLw8x\n"
        self.assertEqual(self.texts(text, self.scan(text)), [("Zq9rT4mkLw8x", "known")])

    def test_other_project_values_are_not_known(self):
        self.write_known()
        other = self.tmp / "other"
        other.mkdir()
        r = self.b.call("scan", project=str(other), path="a", text="a: from-the-shadow-map")
        self.assertEqual(r["spans"], [])


class TestSourceMerge(BridgeTestCase):
    def test_detector_beats_known_on_overlap(self):
        tag = rules.project_tag(self.project)
        maps = self.cache / "maps" / f"{tag}.json"
        maps.parent.mkdir(parents=True)
        maps.write_text(json.dumps({"<SECRET_1>": "hunter2xyz", "<SECRET_2>": "2xyz-more"}))
        text = 'password = "hunter2xyz-more"\nalso hunter2xyz here\n'
        got = self.texts(text, self.scan(text))
        self.assertEqual(got, [("hunter2xyz-more", "detector"), ("hunter2xyz", "known")])

    def test_merged_span_lists_its_parts_and_both_overrides_work_on_them(self):
        p = str(self.project)
        text = 'password = "hunter2xyz@db.internal"\nalso @db.internal\n'
        self.b.call("mark_secret", project=p, value="@db.internal")
        spans = self.scan(text)["spans"]
        self.assertEqual(self.texts(text, {"spans": spans}),
                         [("hunter2xyz@db.internal", "user"), ("@db.internal", "user")])
        self.assertEqual(self.parts(text, spans[0]), [("hunter2xyz@db.internal", "detector"), ("@db.internal", "user")])
        self.assertNotIn("parts", spans[1])                    # a single piece: no parts
        # Unmark acts on the user part: the union text is no rule.
        self.assertFalse(self.b.call("unmark", project=p, value="hunter2xyz@db.internal")["removed"])
        self.assertTrue(self.b.call("unmark", project=p, value="@db.internal")["removed"])
        self.assertEqual(self.texts(text, self.scan(text)), [("hunter2xyz@db.internal", "detector")])
        # Not a Secret on every part removes the whole highlight.
        self.b.call("mark_secret", project=p, value="@db.internal")
        for value, _ in self.parts(text, self.scan(text)["spans"][0]):
            self.assertTrue(self.b.call("mark_not_secret", project=p, value=value)["ok"])
        self.assertEqual(self.scan(text)["spans"], [])

    def test_touching_user_secrets_are_one_span_with_two_parts(self):
        p = str(self.project)
        self.b.call("mark_secret", project=p, value="abcd1234")
        self.b.call("mark_secret", project=p, value="1234wxyz")
        text = "x abcd1234wxyz y\n"
        spans = self.scan(text, path="notes.txt")["spans"]
        self.assertEqual(self.texts(text, {"spans": spans}), [("abcd1234wxyz", "user")])
        self.assertEqual(self.parts(text, spans[0]), [("abcd1234", "user"), ("1234wxyz", "user")])

    def test_parts_offsets_are_utf16_after_an_astral_character(self):
        self.b.call("mark_secret", project=str(self.project), value="@db.internal")
        prefix = '# 😀 𝔘\npassword = "'
        text = prefix + 'hunter2xyz@db.internal"\n'
        span = self.scan(text)["spans"][0]
        self.assertEqual(span["start"], u16(prefix))
        self.assertEqual(self.parts(text, span), [("hunter2xyz@db.internal", "detector"), ("@db.internal", "user")])


class TestDetectorBehaviour(BridgeTestCase):
    detector = "noisy"

    def test_stray_output_does_not_corrupt_protocol(self):
        text = 'password = "hunter2xyz"\n'
        for _ in range(3):
            r = self.scan(text)
            self.assertEqual(self.texts(text, r), [("hunter2xyz", "detector")])
        self.assertTrue(self.b.call("hello")["ok"])
        code, err = self.b.close()
        self.assertEqual(code, 0)
        self.assertIn("stray print from a detector", err)
        self.assertIn("stray fd write", err)


class TestWholeTextDetector(BridgeTestCase):
    detector = "whole"

    def test_detector_span_over_crlf_lines_is_cut_per_line(self):
        text = "password = hunter2xyz\r\ntoken = abc\r\n\r\nlast line"
        self.assertEqual(self.texts(text, self.scan(text)),
                         [("password = hunter2xyz", "detector"), ("token = abc", "detector"), ("last line", "detector")])

    def test_cr_only_line_breaks_are_cut_too(self):
        text = "first value\rsecond value"
        self.assertEqual(self.texts(text, self.scan(text)), [("first value", "detector"), ("second value", "detector")])


class TestWildDetector(BridgeTestCase):
    detector = "wild"

    def test_spans_out_of_range_reversed_or_empty_are_dropped(self):
        self.assertEqual(self.texts("abcdefgh", self.scan("abcdefgh")), [("abcd", "detector")])


class TestDetectorPath(BridgeTestCase):
    detector = "where"  # the span length is the length of the path the detector got

    def test_project_through_a_symlink_gives_the_path_relative_to_its_real_folder(self):
        link = self.tmp / "link"
        link.symlink_to(self.project)
        r = self.b.call("scan", project=str(link), path=str(self.project / "src" / "app.env"), text="x" * 50)
        self.assertEqual(r["spans"], [{"start": 0, "end": len("src/app.env"), "source": "detector"}])


class TestDetectorErrors(BridgeTestCase):
    detector = "boom"

    def test_detector_exception_is_reported(self):
        r = self.b.call("scan", project=str(self.project), path="a.env", text="password = 'hunter2xyz'")
        self.assertFalse(r["ok"])
        self.assertIn("kaboom in the detector", r["error"])
        self.assertIn("boom", r["error"])
        self.assertTrue(self.b.call("hello")["ok"])

    def test_unknown_detector(self):
        b = Bridge({**self.env, "MPG_DETECTOR": "does-not-exist"})
        r = b.call("scan", project=str(self.project), path="a.env", text="x")
        self.assertFalse(r["ok"])
        self.assertIn("unknown detector", r["error"])
        self.assertEqual(b.close()[0], 0)


if __name__ == "__main__":
    unittest.main()
