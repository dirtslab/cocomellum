"""Offline tests for the ACP gateway rules (steps 2–3). No agent, no IDE, no network.

    python3 -m unittest discover -s gateway -p 'test_acp_*.py' -v
"""

import asyncio
import os
import sys
import tempfile
import unittest
from pathlib import Path

_TMP = tempfile.TemporaryDirectory()
os.environ["MPG_CACHE"] = str(Path(_TMP.name) / "cache")  # before shadow.py reads it
os.environ.pop("MPG_PERMIT_ALLOW_ALL", None)
sys.path.insert(0, str(Path(__file__).parent))

from acp_gateway import AGENT, AIR, Gateway, split_hold  # noqa: E402

PASSWORD = "Sup3rS3cretValue42"
STRIPE = "sk_live_51HxQ2kLmN8pR4sT6vW9yZ1aB3cD5eF7g"


def make_repo(name: str, password: str) -> Path:
    repo = Path(_TMP.name) / name
    (repo / "config").mkdir(parents=True)
    (repo / ".env").write_text(f"DB_PASSWORD={password}\nSTRIPE_KEY={STRIPE}\n")
    (repo / "config/app.yaml").write_text(f'db:\n  password: "{password}"\n')
    return repo


def run(coro):
    return asyncio.run(coro)


def texts(outs):
    return "".join(o.msg["params"]["update"]["content"]["text"] for o in outs
                   if o.target == AIR and o.msg.get("method") == "session/update"
                   and o.msg["params"]["update"]["sessionUpdate"] in ("agent_message_chunk", "agent_thought_chunk"))


class GatewayTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.repo = make_repo("demo", PASSWORD)
        cls.repo2 = make_repo("other", "An0therPassw0rdValue")

    def setUp(self):
        self.gw = Gateway()
        self.sid = self.open_session(self.repo, "s1", 1)
        self.ws = self.gw.sessions["s1"]

    def open_session(self, repo, sid, req_id):
        outs = run(self.gw.from_air({"jsonrpc": "2.0", "id": req_id, "method": "session/new", "params": {
            "cwd": str(repo), "mcpServers": [{"type": "stdio", "name": "jetbrains_air_ide", "command": "idea"}]}}))
        self.assertEqual(outs[0].target, AGENT)
        run(self.gw.from_agent({"jsonrpc": "2.0", "id": req_id, "result": {"sessionId": sid}}))
        return sid

    def feed(self, *chunks, kind="agent_message_chunk"):
        outs = []
        for c in chunks:
            outs += run(self.gw.from_agent({"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": self.sid, "update": {"sessionUpdate": kind, "content": {"type": "text", "text": c}}}}))
        return outs

    def end_turn(self, req_id=7):
        run(self.gw.from_air({"jsonrpc": "2.0", "id": req_id, "method": "session/prompt",
                              "params": {"sessionId": self.sid, "prompt": [{"type": "text", "text": "hi"}]}}))
        return run(self.gw.from_agent({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}}))

    # ── step 2 ──

    def test_shadow_is_sanitized_and_mapping_kept(self):
        env = (self.ws.shadow / ".env").read_text()
        self.assertNotIn(PASSWORD, env)
        self.assertIn("<SECRET_", env)
        self.assertEqual(self.ws.restore(env), (self.repo / ".env").read_text())

    def test_session_new_points_agent_at_shadow(self):
        outs = run(self.gw.from_air({"jsonrpc": "2.0", "id": 2, "method": "session/new", "params": {
            "cwd": str(self.repo), "mcpServers": [{"name": "jetbrains_air_ide"}]}}))
        params = outs[0].msg["params"]
        self.assertEqual(params["cwd"], str(self.ws.shadow))
        self.assertEqual(params["mcpServers"], [])

    def test_allow_all_refused(self):
        outs = run(self.gw.from_air({"jsonrpc": "2.0", "id": 3, "method": "session/set_config_option",
                                     "params": {"sessionId": self.sid, "configId": "allow_all", "value": "on"}}))
        self.assertEqual([o.target for o in outs], [AIR])
        self.assertIn("error", outs[0].msg)

    def test_permission_outside_shadow_rejected(self):
        outs = run(self.gw.from_agent({"jsonrpc": "2.0", "id": 0, "method": "session/request_permission", "params": {
            "sessionId": self.sid, "toolCall": {"toolCallId": "t", "rawInput": {"path": "/etc/hostname"}},
            "options": [{"optionId": "ok", "kind": "allow_once"}, {"optionId": "no", "kind": "reject_once"}]}}))
        to_agent = [o for o in outs if o.target == AGENT]
        self.assertEqual(to_agent[0].msg["result"]["outcome"]["optionId"], "no")

    # ── step 3 ──

    def test_split_hold(self):
        self.assertEqual(split_hold("value is <SEC", []), ("value is ", "<SEC"))
        self.assertEqual(split_hold("value is <SECRET_12", []), ("value is ", "<SECRET_12"))
        self.assertEqual(split_hold("done <SECRET_1>", []), ("done <SECRET_1>", ""))
        self.assertEqual(split_hold("a < b", []), ("a < b", ""))
        self.assertEqual(split_hold("see /tmp/sh", ["/tmp/shadow/x"]), ("see ", "/tmp/sh"))

    def test_placeholder_split_across_chunks(self):
        ph = next(k for k, v in self.ws.mapping.items() if v == PASSWORD)
        outs = self.feed("The password is ", ph[:3], ph[3:7], ph[7:], " — keep it safe.")
        self.assertEqual(texts(outs), f"The password is {PASSWORD} — keep it safe.")
        self.assertNotIn("<", texts(outs))

    def test_shadow_path_split_across_chunks(self):
        p = str(self.ws.shadow) + "/config/app.yaml"
        outs = self.feed("Edited ", p[:9], p[9:30], p[30:], ".")
        self.assertEqual(texts(outs), f"Edited {self.repo}/config/app.yaml.")

    def test_thought_chunks_restored(self):
        ph = next(k for k, v in self.ws.mapping.items() if v == STRIPE)
        outs = self.feed("key ", ph[:5], ph[5:], kind="agent_thought_chunk")
        self.assertEqual(texts(outs), f"key {STRIPE}")

    def test_held_text_flushed_before_other_messages_and_turn_end(self):
        held = self.feed("almost <SECRET")
        self.assertEqual(texts(held), "almost ")
        outs = run(self.gw.from_agent({"jsonrpc": "2.0", "method": "session/update", "params": {
            "sessionId": self.sid, "update": {"sessionUpdate": "tool_call", "toolCallId": "t1", "title": "x"}}}))
        self.assertEqual(texts(outs[:1]), "<SECRET")  # released first, unchanged (never became a placeholder)
        self.assertEqual(outs[1].msg["params"]["update"]["sessionUpdate"], "tool_call")
        self.feed("tail <")
        outs = self.end_turn()
        self.assertEqual(texts(outs), "<")
        self.assertEqual(outs[-1].msg["result"]["stopReason"], "end_turn")

    def test_tool_call_paths_diffs_and_git_paths_restored(self):
        ph = next(k for k, v in self.ws.mapping.items() if v == PASSWORD)
        shadow_file = f"{self.ws.shadow}/config/app.yaml"
        outs = run(self.gw.from_agent({"jsonrpc": "2.0", "method": "session/update", "params": {
            "sessionId": self.sid, "update": {
                "sessionUpdate": "tool_call_update", "toolCallId": "call_1", "status": "completed",
                "content": [{"type": "diff", "path": shadow_file,
                             "oldText": f'password: "{ph}"', "newText": f'password: "{ph}"  # db'}],
                "rawOutput": {"detailedContent": f"diff --git a{shadow_file} b{shadow_file}\n"}}}}))
        upd = outs[-1].msg["params"]["update"]
        real_file = f"{self.repo}/config/app.yaml"
        self.assertEqual(upd["toolCallId"], "call_1")
        self.assertEqual(upd["content"][0]["path"], real_file)
        self.assertEqual(upd["content"][0]["newText"], f'password: "{PASSWORD}"  # db')
        self.assertEqual(upd["rawOutput"]["detailedContent"], f"diff --git a{real_file} b{real_file}\n")

    def test_session_list_result_paths_restored(self):
        run(self.gw.from_air({"jsonrpc": "2.0", "id": 9, "method": "session/list", "params": {"cwd": str(self.repo)}}))
        outs = run(self.gw.from_agent({"jsonrpc": "2.0", "id": 9, "result": {
            "sessions": [{"sessionId": "s1", "cwd": str(self.ws.shadow), "title": "fix"}]}}))
        self.assertEqual(outs[-1].msg["result"]["sessions"][0]["cwd"], str(self.repo))

    def test_two_workspaces_use_their_own_mapping(self):
        self.open_session(self.repo2, "s2", 11)
        ws2 = self.gw.sessions["s2"]
        # both repos number their placeholders from 1: the same placeholder means different values
        ph = "<SECRET_1>"
        self.assertNotEqual(self.ws.mapping[ph], ws2.mapping[ph])
        self.sid = "s2"
        self.assertEqual(texts(self.feed(ph)), ws2.mapping[ph])
        self.sid = "s1"
        self.assertEqual(texts(self.feed(ph)), self.ws.mapping[ph])


class SyncTest(unittest.TestCase):
    """Step 5: the agent's edits in the shadow copy reach the real repo, restored."""

    counter = 0

    def setUp(self):
        SyncTest.counter += 1
        self.repo = make_repo(f"sync{SyncTest.counter}", PASSWORD)
        (self.repo / "old.txt").write_text("remove me\n")
        (self.repo / "docs").mkdir()
        (self.repo / "docs/only.md").write_text("bye\n")
        self.gw = Gateway()
        run(self.gw.from_air({"jsonrpc": "2.0", "id": 1, "method": "session/new",
                              "params": {"cwd": str(self.repo), "mcpServers": []}}))
        run(self.gw.from_agent({"jsonrpc": "2.0", "id": 1, "result": {"sessionId": "s"}}))
        self.ws = self.gw.sessions["s"]
        self.sh = self.ws.shadow

    def turn(self, req_id=5):
        run(self.gw.from_air({"jsonrpc": "2.0", "id": req_id, "method": "session/prompt",
                              "params": {"sessionId": "s", "prompt": [{"type": "text", "text": "edit"}]}}))
        return run(self.gw.from_agent({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}}))

    def test_edit_keeps_real_secret(self):
        yaml = self.sh / "config/app.yaml"
        yaml.write_text(yaml.read_text() + "  port: 5432\n")
        outs = self.turn()
        self.assertEqual((self.repo / "config/app.yaml").read_text(),
                         f'db:\n  password: "{PASSWORD}"\n  port: 5432\n')
        self.assertIn("config/app.yaml", texts(outs))      # notice in Air, before the result
        self.assertEqual(outs[-1].msg["result"]["stopReason"], "end_turn")

    def test_new_file_with_placeholder_and_shadow_path_restored(self):
        ph = next(k for k, v in self.ws.mapping.items() if v == PASSWORD)
        (self.sh / "src").mkdir()
        (self.sh / "src/db.py").write_text(f'PW = "{ph}"\nROOT = "{self.sh}"\n')
        self.turn()
        self.assertEqual((self.repo / "src/db.py").read_text(), f'PW = "{PASSWORD}"\nROOT = "{self.repo}"\n')

    def test_deletions_mirrored_and_empty_dirs_removed(self):
        (self.sh / "old.txt").unlink()
        (self.sh / "docs/only.md").unlink()
        (self.sh / "docs").rmdir()
        self.turn()
        self.assertFalse((self.repo / "old.txt").exists())
        self.assertFalse((self.repo / "docs").exists())

    def test_nothing_changed_nothing_written(self):
        outs = self.turn()
        self.assertEqual(texts(outs), "")
        self.assertEqual(len(outs), 1)

    def test_conflict_with_real_edit_is_skipped(self):
        (self.repo / "old.txt").write_text("user edited this meanwhile\n")
        (self.sh / "old.txt").write_text("agent edit\n")
        outs = self.turn()
        self.assertEqual((self.repo / "old.txt").read_text(), "user edited this meanwhile\n")
        self.assertIn("not synced", texts(outs))

    def test_unknown_or_damaged_placeholder_is_skipped(self):
        (self.sh / "old.txt").write_text("x = <SECRET_999>\n")
        (self.sh / "main.txt").write_text("y = <SECRET_\n")
        outs = self.turn()
        self.assertEqual((self.repo / "old.txt").read_text(), "remove me\n")
        self.assertFalse((self.repo / "main.txt").exists())
        self.assertIn("unknown placeholder <SECRET_999>", texts(outs))
        self.assertIn("damaged placeholder", texts(outs))

    def test_never_overwrites_files_outside_the_copy_or_syncs_skipped_dirs(self):
        (self.repo / "big.bin").write_bytes(b"\0" * 10)
        self.ws.snapshot.pop("big.bin", None)  # as if skipped (e.g. > 5 MB): not in the shadow copy
        (self.sh / "big.bin").write_text("agent made this\n")
        (self.sh / ".git").mkdir()
        (self.sh / ".git/HEAD").write_text("ref: refs/heads/main\n")
        self.turn()
        self.assertEqual((self.repo / "big.bin").read_bytes(), b"\0" * 10)
        self.assertFalse((self.repo / ".git").exists())

    def test_second_turn_only_syncs_new_changes(self):
        (self.sh / "old.txt").write_text("v2\n")
        self.turn(5)
        (self.repo / "old.txt").write_text("v2\n")  # unchanged by the user; content equal anyway
        outs = self.turn(6)
        self.assertEqual(texts(outs), "")


class SandboxTest(unittest.TestCase):
    """The agent's bwrap view: shadow copies and its own dir, never the mapping files, logs or $HOME."""

    def setUp(self):
        import sandbox
        self.sandbox = sandbox
        self.cache = Path(_TMP.name) / "sbcache"
        self.bin = Path(_TMP.name) / "bin" / "copilot"
        self.bin.parent.mkdir(exist_ok=True)
        self.bin.write_text("#!/bin/sh\n")
        self.bin.chmod(0o755)

    def wrap(self, env):
        from unittest import mock
        real_which = self.sandbox.shutil.which
        with mock.patch.object(self.sandbox.shutil, "which",
                               lambda c: "/usr/bin/bwrap" if c == "bwrap" else real_which(c)):
            return self.sandbox.wrap([str(self.bin), "--acp"], self.cache, env)

    def test_refuses_without_bwrap(self):
        from unittest import mock
        with mock.patch.object(self.sandbox.shutil, "which", lambda c: None):
            with self.assertRaises(self.sandbox.SandboxError):
                self.sandbox.wrap([str(self.bin)], self.cache, {})

    def test_view_contains_only_shadow_and_agent_dirs(self):
        argv, env, _ = self.wrap({"GH_TOKEN": "tok123"})
        binds = [argv[i + 1] for i, a in enumerate(argv) if a in ("--bind", "--bind-try")]
        self.assertEqual(sorted(binds), sorted([str(self.cache / "shadow"), str(self.cache / "agent")]))
        self.assertIn(str(Path.home()), [argv[i + 1] for i, a in enumerate(argv) if a == "--tmpfs"])
        joined = " ".join(argv)
        self.assertNotIn(str(self.cache / "maps"), joined)
        self.assertNotIn(str(self.cache / "logs"), joined)
        self.assertNotIn("tok123", joined)

    def test_copilot_token_and_home(self):
        argv, env, _ = self.wrap({"GH_TOKEN": "tok123", "GITHUB_TOKEN": "other"})
        self.assertEqual(env["COPILOT_GITHUB_TOKEN"], "tok123")
        self.assertNotIn("GH_TOKEN", env)
        self.assertNotIn("GITHUB_TOKEN", env)
        self.assertEqual(env["COPILOT_HOME"], str(self.cache / "agent/home"))
        self.assertIn("--secret-env-vars=COPILOT_GITHUB_TOKEN,GH_TOKEN,GITHUB_TOKEN", argv)


if __name__ == "__main__":
    unittest.main()
