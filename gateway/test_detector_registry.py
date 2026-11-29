"""detector_registry.py and verdicts.py: the team's detectors (pre, pre_strict, pre_mellum) in the gateways and the
IDE bridge, and the shared per-project verdict file that makes them agree. Offline: Mellum2 is a fake client
plugged into the real semantic.decide functions.

    cd gateway && python3 -m unittest test_detector_registry -v
"""

import json
import os
import re
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_TMP = tempfile.TemporaryDirectory()
if "shadow" not in sys.modules:
    os.environ["MPG_CACHE"] = str(Path(_TMP.name) / "cache")  # before shadow.py reads it
os.environ.pop("MELLUM_KEY", None)  # offline whatever the shell has
sys.path.insert(0, str(Path(__file__).parent))

import detector_registry as reg  # noqa: E402
import shadow  # noqa: E402
import verdicts as vmod  # noqa: E402
from rules import sha  # noqa: E402
from verdicts import Verdicts  # noqa: E402

HOST = "db7.intra.acme-corp.net"      # step 1: ASK (an internal-looking host), so Mellum2 decides
OTHER_HOST = "pg3.intra.example-ops.net"
PASSWORD = "hunter2xyz"               # step 1: MASK, Mellum2 is not asked
FILES = {"config/app.yaml": f"db:\n  password: {PASSWORD}\n  host: localhost\n",
         "deploy.sh": f"ssh admin@{HOST}\n"}


class FakeMellum:
    """Answers `answer` (SAFE or SECRET) to every item of every prompt, like a MellumClient."""

    def __init__(self, answer="SAFE"):
        self.answer, self.calls = answer, 0
        self.stats, self.limits = {}, {}

    def left(self):
        return 1000.0

    def chat(self, prompt, max_tokens=4000):
        self.calls += 1
        n = int(re.search(r"1 to (\d+)\):\s*$", prompt).group(1))
        return "\n".join(f"{i}: {self.answer}" for i in range(1, n + 1))


def mellum(fake):
    return mock.patch.object(reg.semantic.MellumClient, "from_env", return_value=fake)


def no_mellum_call():
    boom = mock.Mock(side_effect=AssertionError("Mellum2 must not be asked here"))
    return mock.patch.object(reg.semantic.MellumClient, "from_env", return_value=mock.Mock(chat=boom, left=lambda: 1e3,
                                                                                          stats={}, limits={}))


class EnvCase(unittest.TestCase):
    counter = 0

    def setUp(self):
        patcher = mock.patch.dict(os.environ, {"MPG_CACHE": str(shadow.CACHE), "MELLUM_CACHE": "",
                                               "GATEWAY_BUDGET_S": ""})
        patcher.start()
        self.addCleanup(patcher.stop)
        Verdicts._instances.clear()
        EnvCase.counter += 1
        self.repo = Path(_TMP.name) / f"repo{EnvCase.counter}"
        for rel, text in FILES.items():
            (self.repo / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / rel).write_text(text)

    def masked(self, spans, files=FILES):
        return {rel: [files[rel][s:e] for s, e in sp] for rel, sp in spans.items()}


class VerdictFileTest(EnvCase):
    def test_hashes_only_private_and_first_verdict_wins(self):
        v = Verdicts.for_project(self.repo)
        self.assertEqual(v.record({HOST: False}, "mellum"), {HOST: False})
        self.assertEqual(v.record({HOST: True, OTHER_HOST: True}, "mellum"), {HOST: False, OTHER_HOST: True})
        raw = v.path.read_text()
        self.assertNotIn(HOST, raw)
        self.assertIn(sha(HOST), raw)
        self.assertEqual(stat.S_IMODE(v.path.stat().st_mode), 0o600)
        self.assertEqual(v.path, shadow.CACHE / "verdicts" / v.path.name)
        self.assertEqual((v.get(HOST), v.get(OTHER_HOST), v.get("never-seen")), (False, True, None))

    def test_docs_outrank_mellum(self):
        v = Verdicts.for_project(self.repo)
        v.record({HOST: True}, "mellum")
        self.assertEqual(v.record({HOST: False}, "docs"), {HOST: False})
        self.assertEqual(v.record({HOST: True}, "mellum"), {HOST: False})

    def test_another_process_write_is_seen(self):
        a = Verdicts.for_project(self.repo)
        self.assertIsNone(a.get(HOST))
        b = Verdicts(self.repo)  # a second instance, like the other gateway or the bridge
        b.record({HOST: False}, "mellum")
        self.assertFalse(a.get(HOST))

    def test_unreadable_file_reads_as_empty_and_is_replaced(self):
        v = Verdicts.for_project(self.repo)
        vmod.private_dir(v.path.parent)
        v.path.write_text("{not json")
        self.assertIsNone(v.get(HOST))
        v.record({HOST: False}, "mellum")
        self.assertEqual(json.loads(v.path.read_text())["version"], 1)


class PreMellumTest(EnvCase):
    def test_team_detectors_registered_next_to_the_starter(self):
        for name in ("noop", "regex", "entropy", "mellum", "pre", "pre_strict", "pre_mellum"):
            self.assertIn(name, reg.REGISTRY)
        self.assertEqual(reg.DEFAULT, "pre_mellum")
        self.assertIs(reg.REGISTRY, reg.detectors.REGISTRY)
        with self.assertRaises(ValueError):
            reg.check("nope")

    def test_without_key_masks_like_pre_and_records_nothing(self):
        self.assertEqual(reg.REGISTRY["pre_mellum"](self.repo, FILES), reg.REGISTRY["pre"](self.repo, FILES))
        self.assertEqual(len(Verdicts.for_project(self.repo)), 0)

    def test_answers_are_recorded_and_reused(self):
        fake = FakeMellum("SAFE")
        with mellum(fake):
            spans = reg.REGISTRY["pre_mellum"](self.repo, FILES)
        self.assertGreater(fake.calls, 0)
        self.assertEqual(self.masked(spans), {"config/app.yaml": [PASSWORD], "deploy.sh": []})
        self.assertFalse(Verdicts.for_project(self.repo).get(HOST))
        self.assertIsNone(Verdicts.for_project(self.repo).get(PASSWORD))  # step 1 MASK: never asked or recorded
        with no_mellum_call():
            again = reg.REGISTRY["pre_mellum"](self.repo, FILES)
        self.assertEqual(again, spans)

    def test_recorded_verdict_applies_without_a_key(self):
        Verdicts.for_project(self.repo).record({HOST: False}, "mellum")
        spans = reg.REGISTRY["pre_mellum"](self.repo, FILES)    # no MELLUM_KEY: no client at all
        self.assertEqual(self.masked(spans)["deploy.sh"], [])

    def test_recorded_secret_masks_even_if_mellum_would_say_safe(self):
        Verdicts.for_project(self.repo).record({HOST: True}, "mellum")
        fake = FakeMellum("SAFE")
        with mellum(fake):
            spans = reg.REGISTRY["pre_mellum"](self.repo, FILES)
        self.assertEqual(self.masked(spans)["deploy.sh"], [HOST])
        self.assertEqual(fake.calls, 0)

    def test_race_applies_the_verdict_in_effect(self):
        # Another process records SECRET while this one is waiting for Mellum2, which then says SAFE.
        store = Verdicts.for_project(self.repo)

        class Racing(FakeMellum):
            def chat(self, prompt, max_tokens=4000):
                Verdicts(store.project).record({HOST: True}, "mellum")
                return super().chat(prompt, max_tokens)
        with mellum(Racing("SAFE")):
            spans = reg.REGISTRY["pre_mellum"](self.repo, FILES)
        self.assertEqual(self.masked(spans)["deploy.sh"], [HOST])

    def test_free_text_uses_step1_and_the_verdict_file_never_mellum(self):
        text = {"prompt": f"ssh to {HOST} or {OTHER_HOST}; password: {PASSWORD}"}
        with no_mellum_call():
            before = reg.for_text("pre_mellum", self.repo)(None, text)
            Verdicts.for_project(self.repo).record({HOST: False}, "mellum")
            after = reg.for_text("pre_mellum", self.repo)(None, text)
        self.assertIn(HOST, self.masked(before, text)["prompt"])
        self.assertNotIn(HOST, self.masked(after, text)["prompt"])
        self.assertIn(OTHER_HOST, self.masked(after, text)["prompt"])
        esc = {"prompt": json.dumps({"cmd": f'ssh "{HOST}"'})}
        self.assertNotIn(HOST, "".join(self.masked(reg.for_text("pre_mellum", self.repo)(None, esc), esc)["prompt"]))
        self.assertEqual(reg.for_text("regex", self.repo)(None, FILES), reg.REGISTRY["regex"](None, FILES))

    def test_interactive_defaults_only_when_unset(self):
        reg.REGISTRY["pre_mellum"](self.repo, {"a.txt": "nothing here\n"})
        self.assertEqual(os.environ["GATEWAY_BUDGET_S"], reg.DEFAULT_BUDGET_S)
        cache = Path(os.environ["MELLUM_CACHE"])
        self.assertEqual(cache, shadow.CACHE / "mellum-answers")
        self.assertEqual(stat.S_IMODE(cache.stat().st_mode), 0o700)
        with mock.patch.dict(os.environ, {"GATEWAY_BUDGET_S": "7", "MELLUM_CACHE": str(Path(_TMP.name) / "mine")}):
            reg.REGISTRY["pre_mellum"](self.repo, {"a.txt": "nothing here\n"})
            self.assertEqual(os.environ["GATEWAY_BUDGET_S"], "7")


class ShadowAndIdeAgreeTest(EnvCase):
    def setUp(self):
        super().setUp()
        p = mock.patch.object(shadow, "DETECTOR", "pre_mellum")
        p.start()
        self.addCleanup(p.stop)

    def test_ide_scan_first_then_gateway_uses_its_verdict(self):
        with mellum(FakeMellum("SAFE")):   # the IDE scans one file (the bridge calls the detector like this)
            ide = reg.REGISTRY["pre_mellum"](self.repo, {"deploy.sh": FILES["deploy.sh"]})
        self.assertEqual(ide["deploy.sh"], [])
        ws = shadow.Workspace(str(self.repo))
        with no_mellum_call():
            ws.build()
            masked, _ = ws.mask_text(f"ssh to {HOST}, not {OTHER_HOST}; password {PASSWORD}")
        self.assertEqual((ws.shadow / "deploy.sh").read_text(), FILES["deploy.sh"])
        self.assertIn(HOST, masked)              # SAFE in the verdict file
        self.assertNotIn(OTHER_HOST, masked)     # no verdict: masked
        self.assertNotIn(PASSWORD, masked)       # known value

    def test_gateway_first_then_ide_shows_the_same(self):
        ws = shadow.Workspace(str(self.repo))
        with mellum(FakeMellum("SECRET")):
            ws.build()
        self.assertNotIn(HOST, (ws.shadow / "deploy.sh").read_text())
        with no_mellum_call():
            ide = reg.REGISTRY["pre_mellum"](self.repo, {"deploy.sh": FILES["deploy.sh"]})
        self.assertEqual(self.masked(ide)["deploy.sh"], [HOST])

    def test_without_mellum_everything_unsure_is_masked(self):
        ws = shadow.Workspace(str(self.repo))
        ws.build()
        self.assertNotIn(HOST, (ws.shadow / "deploy.sh").read_text())
        masked, _ = ws.mask_text(f"ssh to {HOST}")
        self.assertNotIn(HOST, masked)


if __name__ == "__main__":
    unittest.main()
