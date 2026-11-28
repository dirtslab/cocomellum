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


if __name__ == "__main__":
    unittest.main()
