"""Process-level tests of Co-Co Mellum's tools: bin/gateway-acp (acp_proxy.py as Air starts it), acp_smoke.py
driving it end to end, acp_log_summary.py and bin/install-air. The downstream agent is always a local fake,
never Copilot; no IDE, no network, MPG_SANDBOX=0 and a temporary HOME and MPG_CACHE.

    MPG_DETECTOR=regex python3 -m unittest discover -s gateway -p 'test_acp_*.py' -v
"""

import json
import os
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
PASSWORD = "Sup3rS3cretValue42"

# Answers initialize, session/new and session/prompt like an ACP agent, and appends every line it receives to
# $FAKE_RECORD (what the agent saw). $FAKE_MODE: "exit" exits 3 after initialize; "close-stdout" closes its
# stdout after initialize and waits for stdin to close, then exits 5.
FAKE_AGENT = textwrap.dedent("""\
    import json, os, sys
    record, mode = os.environ.get("FAKE_RECORD"), os.environ.get("FAKE_MODE", "")

    def send(m):
        sys.stdout.write(json.dumps(m) + "\\n")
        sys.stdout.flush()

    for line in sys.stdin:
        if record:
            with open(record, "a") as f:
                f.write(line)
        m = json.loads(line)
        method, mid, params = m.get("method"), m.get("id"), m.get("params") or {}
        if method == "initialize":
            env = sorted(k for k in os.environ if k.startswith(("MELLUM_", "MPG_", "GATEWAY_")))
            send({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": 1, "_meta": {
                "argv": sys.argv[1:], "cwd": os.getcwd(), "env": env}}})
            if mode == "exit":
                sys.exit(3)
            if mode == "close-stdout":
                os.close(1)
                sys.stdin.read()  # until the gateway closes our stdin
                os._exit(5)
        elif method == "session/new":
            send({"jsonrpc": "2.0", "id": mid, "result": {"sessionId": "fake-1"}})
        elif method == "session/prompt":
            text = "".join(b.get("text", "") for b in params["prompt"] if b.get("type") == "text")
            send({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": params["sessionId"],
                  "update": {"sessionUpdate": "agent_message_chunk",
                             "content": {"type": "text", "text": "echo: " + text}}}})
            send({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
""")


class ToolTestCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.cache = self.tmp / "cache"
        self.agent = self.tmp / "fake-agent"
        self.agent.write_text(f"#!{sys.executable}\n" + FAKE_AGENT)
        self.agent.chmod(0o755)
        self.record = self.tmp / "agent-saw.jsonl"
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        (self.repo / ".env").write_text(f"DB_PASSWORD={PASSWORD}\n")
        env = {k: v for k, v in os.environ.items() if not k.startswith(("MPG_", "MELLUM_", "GATEWAY_", "FAKE_"))}
        env.update(HOME=str(self.home), MPG_CACHE=str(self.cache), MPG_DETECTOR="regex", MPG_SANDBOX="0",
                   MELLUM_KEY="dummy-not-a-key", GATEWAY_BUDGET_S="1", COPILOT_ACP=str(self.agent),
                   FAKE_RECORD=str(self.record))
        self.env = env

    def agent_saw(self) -> list[dict]:
        return [json.loads(line) for line in self.record.read_text().splitlines()]


class LauncherTest(ToolTestCase):
    def start(self, *args, mode=""):
        p = subprocess.Popen([str(ROOT / "bin/gateway-acp"), *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, env=dict(self.env, FAKE_MODE=mode),
                             cwd=self.repo)  # Air may start us in the real project
        self.addCleanup(lambda: p.poll() is None and p.kill())
        return p

    def finish(self, p, timeout=30):
        """Wait while our end of the gateway's stdin stays open (Air is still there)."""
        try:
            code = p.wait(timeout=timeout)
        finally:
            p.stdin.close()
        out, err = p.stdout.read(), p.stderr.read()
        p.stdout.close()
        p.stderr.close()
        return code, out, err

    def initialize(self, p):
        p.stdin.write(b'{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":1,'
                      b'"clientCapabilities":{"fs":{"readTextFile":true,"writeTextFile":true},"terminal":true}}}\n')
        p.stdin.flush()
        return json.loads(p.stdout.readline())

    def test_default_downstream_scrubbed_env_shadow_cwd_and_clean_stdout(self):
        p = self.start()
        reply = self.initialize(p)
        p.stdin.close()  # Air goes away
        code = p.wait(timeout=30)
        rest, err = p.stdout.read(), p.stderr.read()
        p.stdout.close()
        p.stderr.close()
        self.assertEqual(code, 0, err)
        self.assertEqual(rest, b"")  # stdout carries ACP messages only
        meta = reply["result"]["_meta"]
        self.assertEqual(meta["argv"], ["--acp", "--stdio"])  # no --downstream: $COPILOT_ACP --acp --stdio
        self.assertEqual(meta["env"], [])  # no MELLUM_KEY, MPG_*, GATEWAY_* for the agent
        self.assertEqual(os.path.realpath(meta["cwd"]), str(self.cache / "shadow"))
        caps = self.agent_saw()[0]["params"]["clientCapabilities"]
        self.assertEqual(caps, {"fs": {"readTextFile": False, "writeTextFile": False}, "terminal": False})
        logs = list((self.cache / "logs").glob("acp-*.jsonl"))
        self.assertEqual(len(logs), 1)
        self.assertEqual(stat.S_IMODE(logs[0].stat().st_mode), 0o600)
        self.assertFalse((self.home / ".cache").exists())  # MPG_CACHE moves the logs too

    def test_explicit_downstream_kept(self):
        p = self.start("--downstream", str(self.agent), "--custom")
        self.assertEqual(self.initialize(p)["result"]["_meta"]["argv"], ["--custom"])
        p.stdin.close()
        self.assertEqual(p.wait(timeout=30), 0)
        p.stdout.close()
        p.stderr.close()

    def test_agent_exit_code_kept_while_air_keeps_stdin_open(self):
        p = self.start(mode="exit")
        self.initialize(p)
        code, _, err = self.finish(p)
        self.assertEqual(code, 3, err)
        self.assertNotIn(b"Fatal Python error", err)

    def test_agent_stopped_when_its_output_ends(self):
        p = self.start(mode="close-stdout")
        self.initialize(p)
        code, _, err = self.finish(p)  # hung forever before: the agent's stdin was never closed
        self.assertEqual(code, 5, err)
        self.assertNotIn(b"Fatal Python error", err)


class SmokeTest(ToolTestCase):
    def test_smoke_through_the_gateway_masks_the_prompt(self):
        p = subprocess.run([sys.executable, str(HERE / "acp_smoke.py"), "--cwd", str(self.repo), "--timeout", "60",
                            "--prompt", f"my password is {PASSWORD}", "--", str(ROOT / "bin/gateway-acp")],
                           env=self.env, capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr)
        # Air's side: the notice, and the agent's echo restored to the real value
        self.assertIn("masked 1 value(s) in your prompt", p.stdout)
        self.assertIn(f"echo: my password is {PASSWORD}", p.stdout)
        self.assertIn("stopReason: end_turn", p.stdout)
        # the agent's side: shadow cwd, no Air MCP server, a placeholder instead of the password
        saw = self.agent_saw()
        new = next(m for m in saw if m.get("method") == "session/new")
        self.assertEqual(new["params"]["mcpServers"], [])
        self.assertTrue(new["params"]["cwd"].startswith(str(self.cache / "shadow")))
        self.assertNotIn(PASSWORD, self.record.read_text())
        self.assertNotIn(str(self.repo), self.record.read_text())
        prompt = next(m for m in saw if m.get("method") == "session/prompt")
        self.assertRegex(prompt["params"]["prompt"][0]["text"], r"^my password is <SECRET_\d+>$")


class LogSummaryTest(ToolTestCase):
    def summary(self, *args, **env):
        return subprocess.run([sys.executable, str(HERE / "acp_log_summary.py"), *args],
                              env=dict(self.env, **env), capture_output=True, text=True, timeout=30)

    def write_log(self, path: Path, entries, tail=""):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(json.dumps(e) + "\n" for e in entries) + tail)
        return path

    def test_picks_newest_gateway_acp_log_not_the_live_gateway_log(self):
        logs = self.cache / "logs"
        acp = self.write_log(logs / "acp-20261129-100000-1.jsonl", [{"dir": "PROXY", "note": "shadow gateway"}])
        live = self.write_log(logs / "acp-live-20261129-100001-2.jsonl", [{"dir": "PROXY", "note": "live gateway"}])
        os.utime(live, (time.time() + 60, time.time() + 60))
        p = self.summary()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn(f"log: {acp}", p.stdout)
        self.assertIn("shadow gateway", p.stdout)
        self.assertNotIn("live gateway", p.stdout)

    def test_mpg_logs_honoured(self):
        acp = self.write_log(self.tmp / "elsewhere/acp-20261129-100000-1.jsonl", [{"dir": "PROXY", "note": "n"}])
        p = self.summary(MPG_LOGS=str(self.tmp / "elsewhere"))
        self.assertIn(f"log: {acp}", p.stdout)
        self.assertEqual(self.summary(MPG_LOGS=str(self.tmp / "empty")).returncode, 1)

    def test_odd_entries_counted_not_fatal(self):
        log = self.write_log(self.tmp / "odd.jsonl", [
            {"dir": "AIR→AGENT", "id": 1, "method": "initialize",
             "msg": {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}},
            {"dir": "AGENT→AIR"},  # a JSON line that was not an object: no "msg"
            {"dir": "AGENT→AIR", "raw": "not json"},
            {"dir": "AGENT→AIR", "method": "session/update",
             "msg": {"jsonrpc": "2.0", "method": "session/update", "params": [1]}},
            {"dir": "AGENT→AIR", "id": 1, "msg": {"jsonrpc": "2.0", "id": 1, "result": {}}},
        ], tail='{"dir": "AGENT→AI')  # cut off by a crash
        p = self.summary(str(log))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("↳ result of initialize", p.stdout)
        self.assertIn("2 line(s) on the wire that are not a JSON object", p.stdout)
        self.assertIn("1 unreadable log line(s)", p.stdout)


class InstallAirTest(ToolTestCase):
    def install(self, *args):
        return subprocess.run([sys.executable, str(ROOT / "bin/install-air"), *args], env=self.env,
                              capture_output=True, text=True, timeout=30)

    @property
    def cfg(self) -> Path:
        return self.home / ".jetbrains/acp.json"

    def test_only_gateway_launchers_accepted(self):
        for bad in ("cocomellum-bridge", "model-view", "install-air", "nope", "../bin/gateway-acp", ""):
            p = self.install("X", bad)
            self.assertNotEqual(p.returncode, 0, bad)
            self.assertIn("choose from: gateway-acp", p.stderr)
        self.assertFalse(self.cfg.exists())
        self.assertEqual(self.install("X", "gateway-acp").returncode, 0)

    def test_existing_file_kept_private_and_entry_merged(self):
        self.cfg.parent.mkdir()
        self.cfg.write_text(json.dumps({"agent_servers": {"Co-Co Mellum": {"env": {"K": "v"}}, "Other": {}}}))
        self.cfg.chmod(0o644)
        p = self.install()
        self.assertEqual(p.returncode, 0, p.stderr)
        cfg = json.loads(self.cfg.read_text())
        self.assertEqual(cfg["agent_servers"]["Co-Co Mellum"],
                         {"env": {"K": "v"}, "command": str(ROOT / "bin/gateway-acp")})
        self.assertIn("Other", cfg["agent_servers"])
        self.assertEqual(stat.S_IMODE(self.cfg.stat().st_mode), 0o600)
        self.assertEqual([f.name for f in self.cfg.parent.iterdir()], ["acp.json"])  # no temp file left

    def test_unexpected_shape_refused_cleanly(self):
        self.cfg.parent.mkdir()
        for content in ('{"agent_servers": {"Co-Co Mellum": "oops"}}', "[]", "{broken"):
            self.cfg.write_text(content)
            p = self.install()
            self.assertNotEqual(p.returncode, 0, content)
            self.assertNotIn("Traceback", p.stderr)
            self.assertEqual(self.cfg.read_text(), content)


if __name__ == "__main__":
    unittest.main()
