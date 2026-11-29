"""The live gateway with the team's pre_mellum detector (gateway/detector_registry.py): the repo scan runs the
full detector and records Mellum2's answers in the project's verdict file (gateway/verdicts.py); requests get step 1
plus that file, never a Mellum2 call. Offline: Mellum2 is a fake client that answers SAFE to every item.

    cd cocomellum && python3 -m unittest discover -s live-gateway -p 'test_live_pre_mellum.py' -v
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_CACHE = tempfile.mkdtemp(prefix="mpg-live-pre-mellum-")
os.environ.setdefault("MPG_CACHE", _CACHE)
os.environ["MPG_DETECTOR"] = "regex"  # the other live tests' default; these tests pass pre_mellum explicitly
os.environ.pop("MELLUM_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(1, str(Path(__file__).resolve().parent.parent / "gateway"))

import detector_registry as reg  # noqa: E402
from live_vault import Vault  # noqa: E402
from rules import Rules  # noqa: E402
from verdicts import Verdicts  # noqa: E402

HOST = "db7.intra.acme-corp.net"      # step 1: ASK, so Mellum2 decides
OTHER_HOST = "pg3.intra.example-ops.net"
PASSWORD = "hunter2xyz"               # step 1: MASK


class FakeMellum:
    def __init__(self):
        self.calls = 0
        self.stats, self.limits = {}, {}

    def left(self):
        return 1000.0

    def chat(self, prompt, max_tokens=4000):
        self.calls += 1
        n = int(re.search(r"1 to (\d+)\):\s*$", prompt).group(1))
        return "\n".join(f"{i}: SAFE" for i in range(1, n + 1))


def mellum(fake):
    return mock.patch.object(reg.semantic.MellumClient, "from_env", return_value=fake)


def tearDownModule():
    shutil.rmtree(_CACHE, ignore_errors=True)


class LivePreMellumTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(dir=_CACHE))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        patcher = mock.patch.dict(os.environ, {"MPG_CACHE": str(self.tmp / "cache"), "MELLUM_CACHE": "",
                                               "GATEWAY_BUDGET_S": ""})
        patcher.start()
        self.addCleanup(patcher.stop)
        Verdicts._instances.clear()
        Rules._instances.clear()
        self.repo = self.tmp / "repo"
        (self.repo / "config").mkdir(parents=True)
        (self.repo / "config/app.yaml").write_text(f"db:\n  password: {PASSWORD}\n")
        (self.repo / "deploy.sh").write_text(f"ssh admin@{HOST}\n")

    def vault(self):
        return Vault(self.tmp / "live" / "vault.json", detector="pre_mellum", rules=Rules.for_project(self.repo))

    def test_value_seen_before_a_verdict_stays_masked(self):
        v = self.vault()
        masked, _ = v.mask_text(f"ssh {HOST}")
        self.assertNotIn(HOST, masked)  # no verdict yet: fail closed
        with mellum(FakeMellum()):
            v.scan_repo(self.repo)
        masked, _ = v.mask_text(f"ssh {HOST}")
        self.assertNotIn(HOST, masked)  # a vault value now (the IDE shows it as "known"); Not a Secret lifts it

    def test_scan_records_verdicts_and_requests_honour_them(self):
        v, fake = self.vault(), FakeMellum()
        with mellum(fake):
            r = v.scan_repo(self.repo)
        self.assertGreater(fake.calls, 0)
        self.assertEqual(r["values_found"], 1)  # the password; the host was judged SAFE
        self.assertFalse(Verdicts.for_project(self.repo).get(HOST))
        with mock.patch.object(reg, "decide", mock.Mock(side_effect=AssertionError("no Mellum2 per request"))):
            masked, _ = v.mask_text(f"ssh {HOST} or {OTHER_HOST} with {PASSWORD}")
        self.assertIn(HOST, masked)
        self.assertNotIn(OTHER_HOST, masked)
        self.assertNotIn(PASSWORD, masked)

    def test_a_verdict_recorded_elsewhere_applies_to_the_next_request(self):
        v = self.vault()
        text = f"ssh {HOST}"
        self.assertEqual(v._detector_spans(text), [(4, 4 + len(HOST))])
        Verdicts(self.repo).record({HOST: False}, "mellum")  # e.g. an IDE scan, in the bridge process
        self.assertEqual(v._detector_spans(text), [])          # not served from the per-text cache

    def test_unchanged_files_are_not_scanned_again(self):
        with mellum(FakeMellum()):
            self.vault().scan_repo(self.repo)
        v = self.vault()
        with mock.patch.object(reg, "decide", mock.Mock(side_effect=AssertionError("cached files: no scan"))):
            r = v.scan_repo(self.repo)
            masked, _ = v.mask_text(f"ssh {HOST}")
        self.assertEqual(r["cached"], 2)
        self.assertIn(HOST, masked)

    def test_scan_without_mellum_masks_everything_unsure(self):
        v = self.vault()
        r = v.scan_repo(self.repo)
        self.assertEqual(r["values_found"], 2)
        masked, _ = v.mask_text(f"ssh {HOST}")
        self.assertNotIn(HOST, masked)

    def test_one_detector_call_for_the_whole_repo(self):
        for i in range(250):
            (self.repo / f"f{i}.txt").write_text("nothing\n")
        calls = []
        real = reg.decide

        def spy(repo, files, store):
            calls.append(len(files))
            return real(repo, files, store)
        with mock.patch.object(reg, "decide", spy):
            self.vault().scan_repo(self.repo)
        self.assertEqual(calls, [252])

if __name__ == "__main__":
    unittest.main()
