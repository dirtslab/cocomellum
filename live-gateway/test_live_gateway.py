"""Offline tests for the ACP side of the live gateway (live_gateway.py, live_sandbox.py, bin/gateway-live,
bin/install-air). No Copilot, no IDE, no network: the proxy and its stats are fakes.

    python3 -m unittest discover -s live-gateway -p 'test_*.py' -v
"""

from __future__ import annotations

import asyncio
import copy
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

_TMP = tempfile.TemporaryDirectory()
os.environ["MPG_CACHE"] = str(Path(_TMP.name) / "cache")  # before shadow.py reads it
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(1, str(HERE.parent / "gateway"))  # shared ACP/sandbox/shadow modules

import live_gateway  # noqa: E402
import live_sandbox  # noqa: E402
import rules  # noqa: E402
from acp_gateway import AGENT, AIR  # noqa: E402
from acp_proxy import AIR_TO_AGENT, Router, TrafficLog  # noqa: E402
from live_gateway import LiveGateway, ProjectVaults, downstream_env, trust_bundle  # noqa: E402
from live_vault import ScanGate, Vault, VaultSet  # noqa: E402

PASSWORD = "Sup3rS3cretValue42"
STRIPE = "sk_live_51HxQ2kLmN8pR4sT6vW9yZ1aB3cD5eF7g"


def run(coro):
    return asyncio.run(coro)


def make_repo(name: str) -> Path:
    repo = Path(_TMP.name) / name
    (repo / "config").mkdir(parents=True)
    (repo / ".env").write_text(f"DB_PASSWORD={PASSWORD}\nSTRIPE_KEY={STRIPE}\n")
    (repo / "config/app.yaml").write_text(f'db:\n  password: "{PASSWORD}"\n')
    return repo


class FakeStats:
    """Stats.snapshot() shape of live_mitm; tests move the counters as the proxy would."""

    def __init__(self):
        self.s = {"model_calls": 0, "other_requests": 0, "masked": 0, "placeholders": [], "telemetry_blocked": 0,
                  "failed_closed": 0, "upstream_errors": 0, "ws_connections": 0}

    def snapshot(self) -> dict:
        return copy.deepcopy(self.s)

    def bump(self, calls=0, masked=0, placeholders=(), telemetry=0, failed=0):
        self.s["model_calls"] += calls
        self.s["masked"] += masked
        self.s["placeholders"] = sorted(set(self.s["placeholders"]) | set(placeholders))
        self.s["telemetry_blocked"] += telemetry
        self.s["failed_closed"] += failed


def notice_text(out) -> str:
    return out.msg["params"]["update"]["content"]["text"]


class LiveGatewayTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.repo = make_repo("demo")

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(dir=_TMP.name))
        self.vault = Vault(self.dir / "vault.json", detector="regex")
        self.stats = FakeStats()
        self.gate = ScanGate()
        self.notes: list[str] = []
        self.gw = LiveGateway(self.vault, self.stats, self.gate, note=self.notes.append)

    def tearDown(self):
        self.assertTrue(self.gate.wait(30))  # no scan thread outlives its test

    def open_session(self, cwd, sid="s1", req_id=1):
        msg = {"jsonrpc": "2.0", "id": req_id, "method": "session/new", "params": {
            "cwd": str(cwd), "mcpServers": [{"type": "stdio", "name": "jetbrains_air_ide", "command": "idea",
                                             "args": [], "env": []}]}}
        original = copy.deepcopy(msg)
        outs = run(self.gw.from_air(msg))
        self.assertEqual(len(outs), 1)
        self.assertEqual(outs[0].target, AGENT)
        self.assertFalse(outs[0].synthetic)
        self.assertEqual(outs[0].msg, original)  # unchanged: real cwd, Air's MCP server kept
        reply = {"jsonrpc": "2.0", "id": req_id, "result": {"sessionId": sid}}
        outs = run(self.gw.from_agent(copy.deepcopy(reply)))
        self.assertEqual([(o.target, o.msg) for o in outs], [(AIR, reply)])
        return sid

    def prompt(self, sid="s1", req_id=2):
        msg = {"jsonrpc": "2.0", "id": req_id, "method": "session/prompt",
               "params": {"sessionId": sid, "prompt": [{"type": "text", "text": "hi"}]}}
        outs = run(self.gw.from_air(copy.deepcopy(msg)))
        self.assertEqual([(o.target, o.msg) for o in outs], [(AGENT, msg)])

    def end_turn(self, req_id=2, stop="end_turn"):
        reply = {"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": stop}}
        outs = run(self.gw.from_agent(copy.deepcopy(reply)))
        self.assertEqual(outs[-1].msg, reply)  # the result itself, unchanged and last
        self.assertFalse(outs[-1].synthetic)
        return outs[:-1]

    def test_scan_runs_and_releases_gate(self):
        self.open_session(self.repo)
        self.assertTrue(self.gate.wait(30))
        values = set(self.vault.mapping().values())
        self.assertIn(PASSWORD, values)
        self.assertIn(STRIPE, values)
        self.assertTrue(any("scan" in n for n in self.notes))

    def test_turn_notice_order_and_content(self):
        self.open_session(self.repo)
        self.assertTrue(self.gate.wait(30))
        self.prompt()
        self.stats.bump(calls=3, masked=5, placeholders=["<SECRET_1>", "<SECRET_2>", "<SECRET_10>"], telemetry=2)
        notices = self.end_turn()
        self.assertEqual(len(notices), 1)
        n = notices[0]
        self.assertTrue(n.synthetic)
        self.assertEqual(n.target, AIR)
        self.assertEqual(n.msg["method"], "session/update")
        self.assertEqual(n.msg["params"]["sessionId"], "s1")
        self.assertEqual(n.msg["params"]["update"]["sessionUpdate"], "agent_message_chunk")
        text = notice_text(n)
        self.assertIn("🔒 Co-Co Mellum Live:", text)
        self.assertEqual(text.strip().count("\n"), 0)  # one combined line
        self.assertIn("3 model calls this turn", text)
        self.assertIn("5 secret occurrences masked", text)
        self.assertIn("<SECRET_1>, <SECRET_2>, <SECRET_10>", text)  # numeric order
        self.assertIn("telemetry blocked 2×", text)
        self.assertIn("files in place", text)  # first turn: scan stats
        self.assertNotIn("⚠️", text)

        # second turn: only this turn's delta, no scan stats again
        self.prompt(req_id=3)
        self.stats.bump(calls=1, masked=2, placeholders=["<SECRET_2>"])
        text = notice_text(self.end_turn(req_id=3)[0])
        self.assertIn("1 model call this turn", text)
        self.assertIn("2 secret occurrences masked.", text)  # no placeholder was new this turn
        self.assertNotIn("telemetry", text)
        self.assertNotIn("files in place", text)

    def test_placeholder_list_capped(self):
        self.open_session(self.repo)
        self.prompt()
        self.stats.bump(calls=1, masked=15, placeholders=[f"<SECRET_{i}>" for i in range(1, 16)])
        text = notice_text(self.end_turn()[0])
        self.assertIn("<SECRET_10>, …", text)
        self.assertNotIn("<SECRET_11>", text)

    def test_zero_model_calls_warning(self):
        self.open_session(self.repo)
        self.prompt()
        text = notice_text(self.end_turn()[0])
        self.assertIn("no model calls this turn", text)
        self.assertIn("⚠️ no model call went through the gateway", text)
        # a cancelled turn without calls is normal: no warning
        self.prompt(req_id=3)
        text = notice_text(self.end_turn(req_id=3, stop="cancelled")[0])
        self.assertNotIn("bypassing", text)

    def test_failed_closed_reported(self):
        self.open_session(self.repo)
        self.prompt()
        self.stats.bump(calls=1, failed=2)
        self.assertIn("⚠️ 2 requests not sent", notice_text(self.end_turn()[0]))

    def test_scan_error_is_a_notice_not_a_crash(self):
        self.open_session(Path(_TMP.name) / "does-not-exist")
        self.assertTrue(self.gate.wait(30))
        self.prompt()
        self.stats.bump(calls=1)
        text = notice_text(self.end_turn()[0])
        self.assertIn("repo scan failed", text)

    def test_session_load_scans_and_reports(self):
        msg = {"jsonrpc": "2.0", "id": 7, "method": "session/load",
               "params": {"sessionId": "old", "cwd": str(self.repo), "mcpServers": []}}
        outs = run(self.gw.from_air(copy.deepcopy(msg)))
        self.assertEqual(outs[0].msg, msg)
        self.assertTrue(self.gate.wait(30))
        self.prompt(sid="old", req_id=8)
        self.stats.bump(calls=1)
        self.assertIn("files in place", notice_text(self.end_turn(req_id=8)[0]))

    def test_everything_else_untouched(self):
        self.open_session(self.repo)
        update = {"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": "s1", "update": {
            "sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "<SECRET_1> <SEC"}}}}
        outs = run(self.gw.from_agent(copy.deepcopy(update)))
        self.assertEqual([(o.target, o.msg) for o in outs], [(AIR, update)])
        perm = {"jsonrpc": "2.0", "id": 9, "method": "session/request_permission",
                "params": {"sessionId": "s1", "toolCall": {"locations": [{"path": "/etc/passwd"}]}}}
        outs = run(self.gw.from_agent(copy.deepcopy(perm)))
        self.assertEqual([(o.target, o.msg) for o in outs], [(AIR, perm)])
        error = {"jsonrpc": "2.0", "id": 4, "error": {"code": -1, "message": "x"}}
        self.assertEqual([o.msg for o in run(self.gw.from_agent(copy.deepcopy(error)))], [error])

    def test_repo_outside_sandbox_warned_once(self):
        """With the sandbox on, a repo outside $HOME and MPG_SANDBOX_RW is named once in Air's chat."""
        self.gw.can_see = live_sandbox.agent_can_write
        with mock.patch.dict(os.environ, {"HOME": str(self.dir / "home"), "MPG_SANDBOX_RW": ""}):
            self.open_session(self.repo)
            self.prompt()
            text = notice_text(self.end_turn()[0])
            self.assertIn(f"{os.path.realpath(self.repo)} is outside $HOME and not in MPG_SANDBOX_RW", text)
            self.prompt(req_id=3)
            self.assertNotIn("MPG_SANDBOX_RW", notice_text(self.end_turn(req_id=3)[0]))
        with mock.patch.dict(os.environ, {"HOME": str(self.repo.parent), "MPG_SANDBOX_RW": ""}):
            self.open_session(self.repo, sid="s2", req_id=4)  # inside $HOME: no warning
            self.prompt(sid="s2", req_id=5)
            self.assertNotIn("MPG_SANDBOX_RW", notice_text(self.end_turn(req_id=5)[0]))

    def test_router_relays_original_bytes(self):
        sent = []

        async def to_agent(data):
            sent.append(data)

        async def to_air(data):
            raise AssertionError("nothing goes to Air")

        log = TrafficLog(self.dir / "traffic.jsonl")
        line = (b'{"jsonrpc":"2.0",  "id":1,"method":"session/new","params":{"cwd":"%s","mcpServers":[]}}\n'
                % str(self.repo).encode())
        run(Router(self.gw, log, to_air, to_agent).route(AIR_TO_AGENT, line))
        log.f.close()
        self.assertEqual(sent, [line])
        self.assertTrue(self.gate.wait(30))


class ProjectVaultBindingTest(unittest.TestCase):
    """With a VaultSet the scan fills the project's own vault and the session is bound to it, so the proxy
    finds it from Copilot's session id header."""

    open_session = LiveGatewayTest.open_session

    @classmethod
    def setUpClass(cls):
        cls.repo = make_repo("vaultset-a")
        cls.other = make_repo("vaultset-b")
        (cls.other / ".env").write_text("DB_PASSWORD=OtherProjectPw99\n")
        (cls.other / "config/app.yaml").write_text("db: {}\n")

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(dir=_TMP.name))
        self.vault = VaultSet(self.dir / "vaults", detector="regex")
        self.stats, self.gate, self.notes = FakeStats(), ScanGate(), []
        self.gw = LiveGateway(self.vault, self.stats, self.gate, note=self.notes.append)

    def tearDown(self):
        self.assertTrue(self.gate.wait(30))

    def test_bookkeeping_error_after_bind_keeps_binding_and_relay(self):
        """An error in the rest of the binding bookkeeping (here the sandbox check) is logged as a binding
        error; the session is still bound to its project vault and the reply still reaches Air."""
        def can_see(path):
            raise RuntimeError("no HOME")
        self.gw.can_see = can_see
        self.open_session(self.repo, sid="sess-1", req_id=1)  # asserts the reply is relayed unchanged
        self.open_session(self.other, sid="sess-2", req_id=3)
        self.assertTrue(self.gate.wait(30))
        self.assertIn(PASSWORD, self.vault.resolve(["sess-1"]).mapping().values())
        self.assertIn("OtherProjectPw99", self.vault.resolve(["sess-2"]).mapping().values())
        self.assertTrue(any("binding session sess-1 failed" in n for n in self.notes), self.notes)

    def test_session_bound_to_scanned_project_vault(self):
        self.open_session(self.repo, sid="sess-1", req_id=1)
        self.open_session(self.other, sid="sess-2", req_id=3)
        self.assertTrue(self.gate.wait(30))
        v1, v2 = self.vault.resolve(["sess-1"]), self.vault.resolve(["sess-2"])
        self.assertIsNot(v1, v2)
        self.assertEqual(set(v1.mapping().values()), {PASSWORD, STRIPE})
        self.assertEqual(v2.mapping(), {"<SECRET_1>": "OtherProjectPw99"})  # its own numbering, from 1
        self.assertNotIn(PASSWORD, v2.path.read_text())
        self.assertIsNone(self.vault.resolve(["unknown"]))  # two projects open: unknown session can't be placed


class BrokenProjectVaultTest(unittest.TestCase):
    """A project whose vault can't be opened (corrupt rules file) must fail closed: its requests are refused,
    not masked with the no-project vault, which knows none of the repo's or the user's secrets."""

    open_session = LiveGatewayTest.open_session
    prompt = LiveGatewayTest.prompt
    end_turn = LiveGatewayTest.end_turn

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(dir=_TMP.name))
        self.repo = make_repo(f"broken-{self.dir.name}")
        self.rules_file = rules.rules_path(self.repo)
        self.rules_file.parent.mkdir(parents=True, exist_ok=True)
        self.rules_file.write_text("{not json")
        self.addCleanup(self.rules_file.unlink, missing_ok=True)
        self.vault = ProjectVaults(self.dir / "vaults", detector="regex")
        self.stats, self.gate, self.notes = FakeStats(), ScanGate(), []
        self.gw = LiveGateway(self.vault, self.stats, self.gate, note=self.notes.append)

    def tearDown(self):
        self.assertTrue(self.gate.wait(30))

    def test_requests_refused_and_reported(self):
        self.assertIs(self.vault.resolve([]), self.vault.resolve(["x"]))  # before any project: the fallback
        self.assertIsNotNone(self.vault.resolve([]))
        self.open_session(self.repo)
        self.assertTrue(self.gate.wait(30))
        self.assertIsNone(self.vault.resolve(["s1"]))
        self.assertIsNone(self.vault.resolve([]))  # not the no-project vault: it can't be told apart
        self.assertTrue(any("cannot open the vault" in n for n in self.notes), self.notes)
        self.assertFalse(any("turn notice failed" in n for n in self.notes), self.notes)
        self.prompt()
        text = notice_text(self.end_turn()[0])
        self.assertIn("vault could not be opened", text)
        self.assertIn("refuses its model requests", text)
        self.assertNotIn("only masked as the detector finds them", text)

    def test_session_load_refused_too(self):
        run(self.gw.from_air({"jsonrpc": "2.0", "id": 7, "method": "session/load",
                              "params": {"sessionId": "old", "cwd": str(self.repo), "mcpServers": []}}))
        self.assertTrue(self.gate.wait(30))
        self.assertIsNone(self.vault.resolve(["old"]))

    def test_healthy_project_unaffected_and_repair_works(self):
        good = make_repo(f"good-{self.dir.name}")
        self.open_session(self.repo, sid="bad", req_id=1)
        self.open_session(good, sid="ok", req_id=3)
        self.assertTrue(self.gate.wait(30))
        self.assertIsNone(self.vault.resolve(["bad"]))
        self.assertIn(PASSWORD, self.vault.resolve(["ok"]).mapping().values())
        self.assertIsNone(self.vault.resolve(["unknown"]))
        # The user fixes the rules file: a new session of that project works again.
        self.rules_file.unlink()
        self.open_session(self.repo, sid="bad2", req_id=5)
        self.assertTrue(self.gate.wait(30))
        self.assertIn(PASSWORD, self.vault.resolve(["bad2"]).mapping().values())
        self.assertIsNone(self.vault.resolve(["bad"]))  # bound while broken: still refused


class KeyValuesTest(unittest.TestCase):
    def test_pem_and_base64_lines(self):
        pem = ("-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n  BKcwggSjAgEAAoIBAQC7  \nshort\n"
               "-----END PRIVATE KEY-----\n")
        values = live_gateway._key_values(pem)
        self.assertIn(pem, values)
        self.assertIn(pem.strip(), values)
        self.assertIn("MIIEvQIBADANBgkqhkiG9w0BAQEFAASC", values)
        self.assertIn("BKcwggSjAgEAAoIBAQC7", values)  # stripped
        self.assertNotIn("short", values)               # under 16 characters
        self.assertNotIn("-----BEGIN PRIVATE KEY-----", values)  # header lines are no secret


class DownstreamEnvTest(unittest.TestCase):
    def test_scrub_and_proxy(self):
        base = {"PATH": "/usr/bin", "HOME": "/home/x", "MELLUM_KEY": "k", "MELLUM_URL": "u", "MPG_CACHE": "/c",
                "GATEWAY_BUDGET_S": "1", "NO_PROXY": "*", "no_proxy": "*", "ALL_PROXY": "socks5://x",
                "all_proxy": "socks5://x", "HTTPS_PROXY": "http://corp:3128", "COPILOT_GITHUB_TOKEN": "t"}
        env = downstream_env(base, "http://mpg:tok@127.0.0.1:4242", Path("/c/live/ca/ca.pem"))
        for gone in ("MELLUM_KEY", "MELLUM_URL", "MPG_CACHE", "GATEWAY_BUDGET_S", "ALL_PROXY", "all_proxy"):
            self.assertNotIn(gone, env)
        # The user's NO_PROXY="*" is gone; only loopback skips the proxy (plain-http localhost would get 405).
        self.assertEqual((env["NO_PROXY"], env["no_proxy"]), ("localhost,127.0.0.1,::1",) * 2)
        for var in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
            self.assertEqual(env[var], "http://mpg:tok@127.0.0.1:4242")
        self.assertEqual(env["NODE_EXTRA_CA_CERTS"], "/c/live/ca/ca.pem")
        self.assertEqual(env["COPILOT_AUTO_UPDATE"], "false")
        self.assertEqual(env["PATH"], "/usr/bin")
        self.assertEqual(env["COPILOT_GITHUB_TOKEN"], "t")
        self.assertEqual(base["MELLUM_KEY"], "k")  # input untouched


class TrustBundleTest(unittest.TestCase):
    def test_user_extra_ca_kept_next_to_ours(self):
        """NODE_EXTRA_CA_CERTS replaces, it doesn't add: a corporate CA the user trusted is bundled with ours."""
        d = Path(tempfile.mkdtemp(dir=_TMP.name))
        ca = d / "live" / "ca" / "ca.pem"
        ca.parent.mkdir(parents=True)
        ca.write_text("-----BEGIN CERTIFICATE-----\nOURS\n-----END CERTIFICATE-----\n")
        corp = d / "corp.pem"
        corp.write_text("-----BEGIN CERTIFICATE-----\nCORP\n-----END CERTIFICATE-----")
        self.assertEqual(trust_bundle({}, ca), ca)
        self.assertEqual(trust_bundle({"NODE_EXTRA_CA_CERTS": str(d / "missing.pem")}, ca), ca)
        self.assertEqual(trust_bundle({"NODE_EXTRA_CA_CERTS": str(ca)}, ca), ca)
        b = trust_bundle({"NODE_EXTRA_CA_CERTS": str(corp)}, ca)
        self.assertEqual(b, ca.with_name("bundle.pem"))
        self.assertEqual(b.read_text(), corp.read_text() + "\n" + ca.read_text())
        self.assertEqual(stat.S_IMODE(b.stat().st_mode), 0o600)


class SandboxTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(dir=_TMP.name))
        self.home = self.tmp / "home"
        self.old_env = {k: os.environ.get(k) for k in ("HOME", "MPG_SANDBOX_RO", "MPG_SANDBOX_RW")}
        os.environ["HOME"] = str(self.home)
        os.environ.pop("MPG_SANDBOX_RO", None)
        os.environ.pop("MPG_SANDBOX_RW", None)
        (self.home / ".ssh").mkdir(parents=True)
        (self.home / ".ssh/id_rsa").write_text("PRIVATE KEY\n")
        (self.home / ".netrc").write_text("machine x password y\n")
        (self.home / ".config/gh").mkdir(parents=True)
        (self.home / ".config/gh/hosts.yml").write_text("oauth_token: gho_x\n")
        (self.home / "realaws").mkdir()
        (self.home / "realaws/credentials").write_text("aws_secret_access_key=x\n")
        (self.home / ".aws").symlink_to(self.home / "realaws")
        (self.home / "repo").mkdir()
        (self.home / "repo/app.txt").write_text("hello\n")
        self.cache = self.home / ".cache/mpg"
        (self.cache / "live/ca").mkdir(parents=True)
        (self.cache / "live/vault.json").write_text("{}")
        self.ca = self.cache / "live/ca/ca.pem"
        self.ca.write_text("CERT\n")
        (self.cache / "live/ca/ca.key").write_text("KEY\n")
        (self.tmp / "outside.txt").write_text("not in home\n")

    def tearDown(self):
        for k, v in self.old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    @staticmethod
    def has(argv, *seq):
        n = len(seq)
        return any(tuple(argv[i:i + n]) == seq for i in range(len(argv) - n + 1))

    def fake_agent(self, name):
        p = self.tmp / "bin" / name
        p.parent.mkdir(exist_ok=True)
        p.write_text("#!/bin/sh\nexit 0\n")
        p.chmod(0o755)
        return p

    def test_argv(self):
        if not shutil.which("bwrap"):
            self.skipTest("bwrap not installed")
        agent = self.fake_agent("someagent")
        argv, env, notes = live_sandbox.wrap([str(agent), "--x"], {"A": "1"}, self.cache, self.ca)
        h, c = str(self.home), str(self.cache)
        self.assertTrue(self.has(argv, "--bind", h, h))
        self.assertTrue(self.has(argv, "--tmpfs", f"{h}/.ssh"))
        self.assertTrue(self.has(argv, "--ro-bind", "/dev/null", f"{h}/.netrc"))
        self.assertTrue(self.has(argv, "--tmpfs", f"{h}/.config/gh"))
        self.assertTrue(self.has(argv, "--tmpfs", f"{h}/realaws"))  # symlink hidden at its target
        self.assertTrue(self.has(argv, "--tmpfs", c))
        self.assertTrue(self.has(argv, "--bind", f"{c}/live/agent", f"{c}/live/agent"))
        self.assertTrue(self.has(argv, "--ro-bind", str(self.ca), str(self.ca)))
        self.assertTrue(self.has(argv, "--tmpfs", "/tmp"))
        self.assertTrue(self.has(argv, "--tmpfs", "/run"))
        self.assertTrue(self.has(argv, "--ro-bind", "/usr", "/usr"))
        self.assertFalse(self.has(argv, "--tmpfs", f"{h}/.gnupg"))  # absent paths are not mounted over
        # holes after the home bind, the cache's holes after its tmpfs
        self.assertLess(argv.index(h), argv.index(f"{h}/.ssh"))
        self.assertLess(argv.index(c), argv.index(f"{c}/live/agent"))
        self.assertEqual(argv[-3:], ["--", str(agent.resolve()), "--x"])
        self.assertEqual(env, {"A": "1"})
        self.assertTrue((self.cache / "live/agent/home").is_dir())

    def test_copilot_token(self):
        if not shutil.which("bwrap"):
            self.skipTest("bwrap not installed")
        agent = self.fake_agent("copilot-acp")
        # COPILOT_GITHUB_TOKEN set, so sandbox._copilot_token never runs `gh`
        argv, env, _ = live_sandbox.wrap([str(agent), "--acp"], {"COPILOT_GITHUB_TOKEN": "tok", "GH_TOKEN": "g"},
                                         self.cache, self.ca)
        self.assertEqual(env["COPILOT_GITHUB_TOKEN"], "tok")
        self.assertNotIn("GH_TOKEN", env)
        self.assertEqual(env["COPILOT_HOME"], str(self.cache / "live/agent/home"))
        self.assertEqual(env["COPILOT_CACHE_HOME"], str(self.cache / "live/agent/cache"))
        self.assertIn("--secret-env-vars=COPILOT_GITHUB_TOKEN,GH_TOKEN,GITHUB_TOKEN", argv)

    def test_agent_can_write(self):
        self.assertTrue(live_sandbox.agent_can_write(self.home / "repo"))
        self.assertFalse(live_sandbox.agent_can_write(self.tmp / "outside.txt"))
        os.environ["MPG_SANDBOX_RW"] = f"{self.tmp / 'nonexistent'}:{self.tmp}"
        self.assertTrue(live_sandbox.agent_can_write(self.tmp / "outside.txt"))

    def test_fails_closed_without_bwrap(self):
        old = os.environ["PATH"]
        os.environ["PATH"] = str(self.tmp / "empty")
        try:
            with self.assertRaises(live_sandbox.SandboxError):
                live_sandbox.wrap(["/bin/true"], {}, self.cache, self.ca)
        finally:
            os.environ["PATH"] = old

    def test_bwrap_really_hides(self):
        if not shutil.which("bwrap"):
            self.skipTest("bwrap not installed")
        h, c = self.home, self.cache
        # An extra rw bind of ~/.config must not re-expose ~/.config/gh; a log under $HOME passed as hide= is
        # covered; a rw path outside $HOME becomes visible and writable.
        os.environ["MPG_SANDBOX_RW"] = f"{h}/.config:{self.tmp}/shared"
        (self.tmp / "shared").mkdir()
        log = h / "logs/acp-live.jsonl"
        log.parent.mkdir()
        log.write_text("traffic\n")
        script = " && ".join([
            f"test ! -e {h}/.ssh/id_rsa", f"test -d {h}/.ssh",
            f"test ! -s {h}/.netrc",
            f"test ! -e {h}/.config/gh/hosts.yml",
            f"test ! -e {h}/realaws/credentials", f"test ! -e {h}/.aws/credentials",
            f"test -r {self.ca}",
            f"test ! -e {c}/live/ca/ca.key", f"test ! -e {c}/live/vault.json",
            f"test -w {c}/live/agent",
            f"test ! -e {self.tmp}/outside.txt",
            f"test ! -s {log}",
            f"echo shared > {self.tmp}/shared/x.txt",
            f"grep -q hello {h}/repo/app.txt",
            f"echo new > {h}/repo/new.txt",
            "echo SANDBOX_OK",
        ])
        argv, env, _ = live_sandbox.wrap(["/bin/sh", "-c", script], {"PATH": "/usr/bin:/bin"}, c, self.ca,
                                         hide=[log])
        p = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=30)
        if p.returncode != 0 and "SANDBOX_OK" not in p.stdout and "bwrap:" in p.stderr:
            self.skipTest(f"bwrap cannot run here: {p.stderr.strip()}")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("SANDBOX_OK", p.stdout)
        self.assertEqual((h / "repo/new.txt").read_text(), "new\n")  # the real repo is writable
        self.assertEqual((h / ".ssh/id_rsa").read_text(), "PRIVATE KEY\n")  # host side untouched
        self.assertEqual((self.tmp / "shared/x.txt").read_text(), "shared\n")


class InstallAirTest(unittest.TestCase):
    def run_install(self, home, *args):
        env = dict(os.environ, HOME=str(home))
        return subprocess.run([sys.executable, str(ROOT / "bin/install-air"), *args], env=env,
                              capture_output=True, text=True, timeout=30)

    def test_writes_launcher_and_keeps_entries(self):
        home = Path(tempfile.mkdtemp(dir=_TMP.name))
        cfg_path = home / ".jetbrains/acp.json"
        cfg_path.parent.mkdir()
        cfg_path.write_text(json.dumps({"other": 1, "agent_servers": {
            "Some Agent": {"command": "/x"},
            "Co-Co Mellum Live": {"command": "/old", "env": {"MPG_DETECTOR": "regex"}}}}))
        p = self.run_install(home, "Co-Co Mellum Live", "gateway-live")
        self.assertEqual(p.returncode, 0, p.stderr)
        cfg = json.loads(cfg_path.read_text())
        live = cfg["agent_servers"]["Co-Co Mellum Live"]
        self.assertEqual(live["command"], str(ROOT / "bin/gateway-live"))
        self.assertEqual(live["env"], {"MPG_DETECTOR": "regex"})
        self.assertEqual(cfg["agent_servers"]["Some Agent"], {"command": "/x"})
        self.assertEqual(cfg["other"], 1)

        p = self.run_install(home)  # old usage: default name and gateway-acp
        self.assertEqual(p.returncode, 0, p.stderr)
        cfg = json.loads(cfg_path.read_text())
        self.assertEqual(cfg["agent_servers"]["Co-Co Mellum"]["command"], str(ROOT / "bin/gateway-acp"))
        self.assertEqual(cfg["agent_servers"]["Co-Co Mellum Live"]["command"], str(ROOT / "bin/gateway-live"))

    def test_unknown_launcher_refused(self):
        home = Path(tempfile.mkdtemp(dir=_TMP.name))
        for bad in ("nope", "../bin/gateway-acp", "install-air", "cocomellum-bridge", "model-view"):
            p = self.run_install(home, "X", bad)
            self.assertNotEqual(p.returncode, 0)
        self.assertFalse((home / ".jetbrains/acp.json").exists())


class LauncherTest(unittest.TestCase):
    """Process-level checks. The downstream is always a local fake, never Copilot."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(dir=_TMP.name))
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("MPG_", "MELLUM_"))}
        self.env.update(MPG_CACHE=str(self.tmp / "cache"), HOME=str(self.tmp / "home"))

    def test_mellum_refused(self):
        self.assertTrue(os.access(ROOT / "bin/gateway-live", os.X_OK))
        env = dict(self.env, MPG_DETECTOR="mellum")
        p = subprocess.run([str(ROOT / "bin/gateway-live"), "--log", str(self.tmp / "t.jsonl"),
                            "--downstream", "/bin/true"], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(p.returncode, 1)
        self.assertEqual(p.stdout, "")  # stdout is ACP only
        self.assertIn("mellum", p.stderr)

    def test_full_relay_with_fake_proxy(self):
        """run() end to end: fake live_mitm module, fake ACP agent, MPG_SANDBOX=0, stdin piped."""
        agent = self.tmp / "agent.py"
        agent.write_text(textwrap.dedent("""
            import json, os, sys
            for line in sys.stdin:
                m = json.loads(line)
                if "id" not in m:
                    continue
                meth = m.get("method")
                if meth == "initialize":
                    keys = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "NODE_EXTRA_CA_CERTS", "NO_PROXY",
                            "COPILOT_AUTO_UPDATE")
                    res = {"env": {k: os.environ.get(k) for k in keys},
                           "leaks": [k for k in os.environ if k.startswith(("MELLUM_", "MPG_"))]}
                elif meth == "session/new":
                    res = {"sessionId": "s1"}
                else:
                    print(json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": "s1",
                          "update": {"sessionUpdate": "agent_message_chunk",
                                     "content": {"type": "text", "text": "hi"}}}}), flush=True)
                    res = {"stopReason": "end_turn"}
                print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": res}), flush=True)
        """))
        runner = self.tmp / "runner.py"
        runner.write_text(textwrap.dedent(f"""
            import json, sys, types
            from pathlib import Path
            sys.path.insert(0, {str(HERE)!r})
            sys.path.insert(1, {str(HERE.parent / 'gateway')!r})
            mod = types.ModuleType("live_mitm")
            class CA:
                def __init__(self, d):
                    self.dir, self.cert, self.key = Path(d), Path(d) / "ca.pem", Path(d) / "ca.key"
                def ensure(self):
                    self.dir.mkdir(parents=True, exist_ok=True)
                    self.cert.write_text("CERT")
                    self.key.write_text("-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCfake\\n"
                                        "-----END PRIVATE KEY-----\\n")
            class LiveProxy:
                def __init__(self, vault, stats, ca_dir, log_dir, token=None, **kw):
                    self.ca, self.token, self.kw, self.vault = CA(ca_dir), token, kw, vault
                    Path({str(self.tmp / "proxy.json")!r}).write_text(json.dumps(
                        {{"upstream_proxy": kw.get("upstream_proxy"), "telemetry": kw.get("telemetry"),
                          "gate": hasattr(kw.get("scan_gate"), "wait"), "vaults": type(vault).__name__,
                          "log_dir": str(log_dir)}}))
                def start(self):
                    self.proxy_url = f"http://mpg:{{self.token}}@127.0.0.1:9"
                    return 9
                def stop(self):
                    # What the session's project vault makes of a `cat` of the CA key (known values only).
                    masked = self.vault.resolve(["s1"]).mask_text("cat MIIEvQIBADANBgkqhkiG9w0BAQEFAASCfake",
                                                                  detect=False)[0]
                    Path({str(self.tmp / "stopped")!r}).write_text(masked)
            class Stats:
                def snapshot(self):
                    return {{"model_calls": 0, "masked": 0, "placeholders": [], "telemetry_blocked": 0,
                             "failed_closed": 0, "upstream_errors": 0}}
            mod.LiveProxy, mod.Stats = LiveProxy, Stats
            sys.modules["live_mitm"] = mod
            import live_gateway
            sys.exit(live_gateway.main())
        """))
        repo = make_repo(f"relay-{self.tmp.name}")
        lines = [
            {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": 1}},
            {"jsonrpc": "2.0", "id": 1, "method": "session/new", "params": {"cwd": str(repo), "mcpServers": []}},
            {"jsonrpc": "2.0", "id": 2, "method": "session/prompt",
             "params": {"sessionId": "s1", "prompt": [{"type": "text", "text": "hi"}]}},
        ]
        corp = self.tmp / "corp.pem"
        corp.write_text("CORP-CA\n")
        env = dict(self.env, MPG_SANDBOX="0", MELLUM_KEY="fake-not-a-key", NO_PROXY="*",
                   HTTPS_PROXY="http://corp.example:3128", NODE_EXTRA_CA_CERTS=str(corp))
        p = subprocess.run([sys.executable, str(runner), "--log", str(self.tmp / "t.jsonl"),
                            "--downstream", sys.executable, str(agent)],
                           input="".join(json.dumps(m) + "\n" for m in lines), env=env,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        out = [json.loads(ln) for ln in p.stdout.splitlines()]  # every stdout line is JSON-RPC
        init = next(m for m in out if m.get("id") == 0)["result"]
        self.assertEqual(init["leaks"], [])
        self.assertEqual(init["env"]["NO_PROXY"], "localhost,127.0.0.1,::1")
        self.assertTrue(init["env"]["HTTPS_PROXY"].startswith("http://mpg:"))
        self.assertEqual(init["env"]["HTTPS_PROXY"], init["env"]["HTTP_PROXY"])
        # The corporate CA stays trusted next to ours (chained setup: tunnelled hosts show the corp cert).
        self.assertTrue(init["env"]["NODE_EXTRA_CA_CERTS"].endswith("live/ca/bundle.pem"))
        self.assertEqual(Path(init["env"]["NODE_EXTRA_CA_CERTS"]).read_text(), "CORP-CA\nCERT")
        self.assertEqual(init["env"]["COPILOT_AUTO_UPDATE"], "false")
        # turn end: the notice comes right before the prompt result
        i = next(i for i, m in enumerate(out) if m.get("id") == 2)
        text = out[i - 1]["params"]["update"]["content"]["text"]
        self.assertIn("🔒 Co-Co Mellum Live:", text)
        self.assertIn("bypassing the proxy", text)  # the fake proxy saw no model call
        proxy = json.loads((self.tmp / "proxy.json").read_text())
        self.assertEqual(proxy["upstream_proxy"], "http://corp.example:3128")
        self.assertEqual(proxy["telemetry"], "block")
        self.assertTrue(proxy["gate"])
        self.assertEqual(proxy["vaults"], "ProjectVaults")  # fails closed for a project with a broken vault
        # The CA key is mask-only: masked in every project, but never numbered or written to a vault file.
        self.assertEqual((self.tmp / "stopped").read_text(), "cat <GATEWAY_SECRET>")
        vault_files = list((self.tmp / "cache/live/vaults").glob("*.json"))
        self.assertTrue(vault_files)
        for f in vault_files:
            self.assertNotIn("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCfake", f.read_text())
        self.assertNotIn("fake-not-a-key", (self.tmp / "t.jsonl").read_text())

    def test_agent_stopped_when_its_output_ends(self):
        """The agent's side of the relay ends while Air keeps our stdin open (here the agent closes its stdout;
        a failing agent→Air pump is the same case): the gateway must close the agent's stdin and exit with the
        agent's code, not wait forever, and not abort at interpreter exit (StdinReader's thread still reads)."""
        agent = self.tmp / "agent.py"
        agent.write_text(textwrap.dedent("""
            import os, sys
            print('{"jsonrpc": "2.0", "method": "session/update", "params": {}}', flush=True)
            os.close(1)
            sys.stdin.read()  # until the gateway closes our stdin
            sys.exit(5)
        """))
        runner = self.tmp / "relay.py"
        runner.write_text(textwrap.dedent(f"""
            import asyncio, os, sys
            from pathlib import Path
            sys.path.insert(0, {str(HERE)!r})
            sys.path.insert(1, {str(HERE.parent / 'gateway')!r})
            import live_gateway
            from acp_proxy import TrafficLog
            argv = [sys.executable, {str(agent)!r}]
            log = TrafficLog(Path({str(self.tmp / "relay.jsonl")!r}))
            live_gateway.exit_now(asyncio.run(live_gateway._relay(argv, argv, dict(os.environ), log, None)))
        """))
        p = subprocess.Popen([sys.executable, str(runner)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, env=self.env)
        self.addCleanup(lambda: p.poll() is None and p.kill())
        try:
            code = p.wait(timeout=30)  # stdin stays open: Air is still there
        finally:
            p.stdin.close()
        out, err = p.stdout.read(), p.stderr.read()
        p.stdout.close()
        p.stderr.close()
        self.assertEqual(code, 5, err)
        self.assertNotIn(b"Fatal Python error", err)
        self.assertEqual(json.loads(out)["method"], "session/update")
        self.assertIn("agent output ended", (self.tmp / "relay.jsonl").read_text())


if __name__ == "__main__":
    unittest.main()
