"""Offline tests for the ACP gateway rules (acp_gateway.py: steps 2–5) and the proxy's Router and traffic log
(acp_proxy.py). No agent, no IDE, no network. Process-level tests of bin/gateway-acp are in test_acp_tools.py.

    MPG_DETECTOR=regex python3 -m unittest discover -s gateway -p 'test_acp_*.py' -v
"""

import asyncio
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_TMP = tempfile.TemporaryDirectory()
os.environ["MPG_CACHE"] = str(Path(_TMP.name) / "cache")  # before shadow.py reads it
os.environ.pop("MPG_PERMIT_ALLOW_ALL", None)
sys.path.insert(0, str(Path(__file__).parent))

import rules  # noqa: E402
import shadow  # noqa: E402
from acp_gateway import AGENT, AIR, Gateway, split_hold  # noqa: E402
from acp_proxy import AGENT_TO_AIR, AIR_TO_AGENT, Router, TrafficLog, log_dir  # noqa: E402

PASSWORD = "Sup3rS3cretValue42"
STRIPE = "sk_live_51HxQ2kLmN8pR4sT6vW9yZ1aB3cD5eF7g"
AWS_KEY = "AKIAQ3ZR7TBX5MW2KD9P"  # in no repo: only a prompt brings it in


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


def permission(sid, paths=(), locations=(), req_id=0):
    return {"jsonrpc": "2.0", "id": req_id, "method": "session/request_permission", "params": {
        "sessionId": sid, "toolCall": {"toolCallId": "t", "rawInput": {"paths": list(paths)},
                                       "locations": [{"path": p} for p in locations]},
        "options": [{"optionId": "ok", "kind": "allow_once"}, {"optionId": "no", "kind": "reject_once"}]}}


class GatewayTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.repo = make_repo("demo", PASSWORD)
        cls.repo2 = make_repo("other", "An0therPassw0rdValue")

    def setUp(self):
        self.gw = Gateway()
        self.sid = self.open_session(self.repo, "s1", 1)
        self.ws = self.gw.sessions["s1"]

    def open_session(self, repo, sid, req_id, meta=None):
        params = {"cwd": str(repo), "mcpServers": [{"type": "stdio", "name": "jetbrains_air_ide", "command": "idea"}]}
        if meta:
            params["_meta"] = meta
        outs = run(self.gw.from_air({"jsonrpc": "2.0", "id": req_id, "method": "session/new", "params": params}))
        self.assertEqual(outs[0].target, AGENT)
        run(self.gw.from_agent({"jsonrpc": "2.0", "id": req_id, "result": {"sessionId": sid}}))
        return sid

    def prompt(self, *blocks, req_id=20, sid=None):
        return run(self.gw.from_air({"jsonrpc": "2.0", "id": req_id, "method": "session/prompt",
                                     "params": {"sessionId": sid or self.sid, "prompt": list(blocks)}}))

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
        # answered by the gateway; Air gets only the notice, never the request
        self.assertEqual([o.target for o in outs], [AGENT, AIR])
        self.assertEqual(outs[0].msg["result"]["outcome"]["optionId"], "no")
        self.assertIn("blocked the agent from accessing `/etc/hostname`", texts(outs))

    def assert_rejected(self, msg):
        outs = run(self.gw.from_agent(msg))
        self.assertEqual([o.target for o in outs], [AGENT, AIR], msg)
        self.assertEqual(outs[0].msg["result"]["outcome"]["optionId"], "no")

    def test_relative_escape_home_paths_and_locations_rejected(self):
        self.assert_rejected(permission(self.sid, paths=["../../maps/x.json"]))  # the mapping files
        self.assert_rejected(permission(self.sid, paths=["~/.ssh/id_rsa"]))
        self.assert_rejected(permission(self.sid, paths=["$HOME/.ssh/id_rsa"]))
        self.assert_rejected(permission(self.sid, locations=["/etc/passwd"]))

    def test_permission_inside_shadow_forwarded_with_real_path(self):
        shadow_file = f"{self.ws.shadow}/config/app.yaml"
        outs = run(self.gw.from_agent(permission(self.sid, paths=["config/app.yaml"], locations=[shadow_file])))
        self.assertEqual([o.target for o in outs], [AIR])
        tc = outs[0].msg["params"]["toolCall"]
        self.assertEqual(tc["locations"][0]["path"], f"{self.repo}/config/app.yaml")
        self.assertEqual(tc["toolCallId"], "t")

    def test_additional_roots_per_session_and_broad_roots_ignored(self):
        skills = Path(_TMP.name) / "skills"
        maps = shadow.CACHE / "maps"
        self.open_session(self.repo, "s3", 30,
                          meta={"additionalRoots": [str(skills), "/", str(Path.home()), str(maps)]})
        outs = run(self.gw.from_agent(permission("s3", paths=[f"{skills}/a/SKILL.md"])))
        self.assertEqual([o.target for o in outs], [AIR])
        self.assert_rejected(permission("s3", paths=["/etc/hostname"]))  # "/" was not taken as a root
        self.assert_rejected(permission("s3", paths=[f"{Path.home()}/.bashrc"]))
        self.assert_rejected(permission("s3", paths=[f"{maps}/demo.json"]))  # nor a dir inside the cache
        self.assert_rejected(permission(self.sid, paths=[f"{skills}/a/SKILL.md"]))  # another session's root

    def test_blocked_slash_commands_refused(self):
        for cmd in ("/allow-all", "/yolo", "  /permissions on"):
            outs = self.prompt({"type": "text", "text": cmd})
            self.assertEqual([o.target for o in outs], [AIR], cmd)
            self.assertIn("is disabled", outs[0].msg["error"]["message"])

    def test_blocked_commands_removed_from_air_command_list(self):
        outs = run(self.gw.from_agent({"jsonrpc": "2.0", "method": "session/update", "params": {
            "sessionId": self.sid, "update": {"sessionUpdate": "available_commands_update", "availableCommands": [
                {"name": "allow-all"}, {"name": "model"}, {"name": "yolo"}, {"name": "permissions"}, "junk"]}}}))
        self.assertEqual(outs[-1].msg["params"]["update"]["availableCommands"], [{"name": "model"}])

    def test_allow_all_off_is_forwarded(self):
        outs = run(self.gw.from_air({"jsonrpc": "2.0", "id": 3, "method": "session/set_config_option",
                                     "params": {"sessionId": self.sid, "configId": "allow_all", "value": "off"}}))
        self.assertEqual([o.target for o in outs], [AGENT])

    def test_session_load_binds_session_and_drops_mcp_servers(self):
        outs = run(self.gw.from_air({"jsonrpc": "2.0", "id": 4, "method": "session/load", "params": {
            "sessionId": "old", "cwd": str(self.repo), "mcpServers": [{"name": "jetbrains_air_ide"}]}}))
        self.assertEqual(outs[0].msg["params"]["cwd"], str(self.ws.shadow))
        self.assertEqual(outs[0].msg["params"]["mcpServers"], [])
        self.assertIs(self.gw.sessions["old"], self.ws)

    def test_mcp_servers_dropped_from_every_message(self):
        outs = run(self.gw.from_air({"jsonrpc": "2.0", "id": 5, "method": "session/set_mode", "params": {
            "sessionId": self.sid, "mcpServers": [{"name": "jetbrains_air_ide"}]}}))
        self.assertEqual(outs[0].msg["params"]["mcpServers"], [])

    def test_session_setup_without_cwd_refused(self):
        for method in ("session/new", "session/fork", "session/resume"):
            outs = run(self.gw.from_air({"jsonrpc": "2.0", "id": 6, "method": method,
                                         "params": {"sessionId": self.sid, "mcpServers": [{"name": "x"}]}}))
            self.assertEqual([o.target for o in outs], [AIR], method)
            self.assertIn("error", outs[0].msg)

    def test_failed_build_is_never_forwarded_nor_kept(self):
        home = Path(_TMP.name)  # contains the gateway cache
        for cwd in (home, home / "missing"):
            outs = run(self.gw.from_air({"jsonrpc": "2.0", "id": 8, "method": "session/new",
                                         "params": {"cwd": str(cwd), "mcpServers": []}}))
            self.assertEqual([o.target for o in outs], [AIR])
            self.assertIn("could not prepare the sanitized workspace", outs[0].msg["error"]["message"])
        # no path is rewritten towards a shadow copy that was never built
        self.assertEqual(self.gw.to_shadow(f"{home}/elsewhere/notes.txt"), f"{home}/elsewhere/notes.txt")
        self.assertEqual(list(self.gw.workspaces), [str(self.ws.real)])

    def test_session_list_workspace_does_not_disable_restore(self):
        ph = next(k for k, v in self.ws.mapping.items() if v == PASSWORD)
        run(self.gw.from_air({"jsonrpc": "2.0", "id": 9, "method": "session/list", "params": {"cwd": str(self.repo2)}}))
        outs = run(self.gw.from_agent({"jsonrpc": "2.0", "id": 99, "result": {"note": ph}}))  # no session
        self.assertEqual(outs[-1].msg["result"]["note"], PASSWORD)

    def test_paths_rewritten_by_whole_component(self):
        self.assertEqual(self.gw.to_shadow(f"see {self.repo}/x"), f"see {self.ws.shadow}/x")
        self.assertEqual(self.gw.to_shadow(f"{self.repo}2/x"), f"{self.repo}2/x")

    def test_initialize_hides_air_fs_and_terminal(self):
        outs = run(self.gw.from_air({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
            "protocolVersion": 1,
            "clientCapabilities": {"fs": {"readTextFile": True, "writeTextFile": True}, "terminal": True}}}))
        self.assertEqual(outs[0].msg["params"]["clientCapabilities"],
                         {"fs": {"readTextFile": False, "writeTextFile": False}, "terminal": False})

    def test_agent_fs_and_terminal_requests_refused(self):
        for method, params in (("fs/read_text_file", {"path": f"{self.ws.shadow}/.env"}),
                               ("fs/write_text_file", {"path": f"{self.ws.shadow}/.env", "content": "x"}),
                               ("terminal/create", {"command": "cat", "args": [".env"]})):
            params["sessionId"] = self.sid
            outs = run(self.gw.from_agent({"jsonrpc": "2.0", "id": 40, "method": method, "params": params}))
            self.assertEqual([o.target for o in outs], [AGENT], method)  # never reaches Air
            self.assertEqual(outs[0].msg["id"], 40)
            self.assertIn("not available", outs[0].msg["error"]["message"])
        self.assertEqual(run(self.gw.from_agent({"jsonrpc": "2.0", "method": "terminal/output", "params": {}})), [])

    # ── step 4: the prompt ──

    def test_prompt_text_masked_with_notice(self):
        outs = self.prompt({"type": "text", "text": f"use {PASSWORD} and aws_key={AWS_KEY} please"})
        self.assertEqual([o.target for o in outs], [AIR, AGENT])
        self.assertIn("masked 2 value(s) in your prompt", texts(outs[:1]))
        sent = outs[1].msg["params"]["prompt"][0]["text"]
        self.assertNotIn(PASSWORD, sent)
        self.assertNotIn(AWS_KEY, sent)
        aws_ph = next(k for k, v in self.ws.mapping.items() if v == AWS_KEY)
        self.assertIn(aws_ph, sent)
        self.assertEqual(self.ws.load_mapping()[aws_ph], AWS_KEY)  # saved: a resumed session restores it too
        self.assertEqual(texts(self.feed("got ", aws_ph)), f"got {AWS_KEY}")  # the answer shows the real value

    def test_prompt_without_secrets_unchanged_and_no_notice(self):
        outs = self.prompt({"type": "text", "text": "rename the function"})
        self.assertEqual([o.target for o in outs], [AGENT])
        self.assertEqual(outs[0].msg["params"]["prompt"], [{"type": "text", "text": "rename the function"}])

    def test_prompt_attachments_masked_rewritten_or_left_out(self):
        env = (self.repo / ".env").read_text()
        outs = self.prompt(
            {"type": "resource", "resource": {"uri": f"file://{self.repo}/.env", "text": env}},
            {"type": "resource_link", "uri": f"file://{self.repo}/config/app.yaml", "name": "app.yaml"},
            {"type": "resource", "resource": {"uri": f"file://{self.repo}/key.bin", "blob": "AAEC"}},
            {"type": "x-selection", "content": f"DB_PASSWORD={PASSWORD}"})  # a block type ACP doesn't define
        self.assertEqual([o.target for o in outs], [AIR, AGENT])
        said = texts(outs[:1])
        self.assertIn("masked 2 value(s)", said)
        self.assertIn(f"left out 2 attachment(s) it cannot check for secrets: `file://{self.repo}/key.bin`, "
                      "`an unknown block`", said)
        blocks = outs[1].msg["params"]["prompt"]
        self.assertEqual(len(blocks), 2)
        self.assertEqual(blocks[0]["resource"]["text"], (self.ws.shadow / ".env").read_text())
        self.assertEqual(blocks[0]["resource"]["uri"], f"file://{self.ws.shadow}/.env")
        self.assertEqual(blocks[1]["uri"], f"file://{self.ws.shadow}/config/app.yaml")
        self.assertNotIn(str(self.repo) + "/", json.dumps(outs[1].msg))
        self.assertNotIn(PASSWORD, json.dumps(outs[1].msg))

    def test_prompt_refused_when_the_detector_fails(self):
        def broken(*_a):
            raise RuntimeError("detector down")
        with mock.patch.dict(shadow.detectors.REGISTRY, {shadow.DETECTOR: broken}):
            outs = self.prompt({"type": "text", "text": f"use {PASSWORD}"})
        self.assertEqual([o.target for o in outs], [AIR])
        self.assertIn("not sent", outs[0].msg["error"]["message"])
        self.assertNotIn(20, self.gw.req_session)

    def test_prompt_for_unknown_session_refused(self):
        outs = self.prompt({"type": "text", "text": "hi"}, sid="nope")
        self.assertEqual([o.target for o in outs], [AIR])
        self.assertIn("error", outs[0].msg)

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

    def turn(self, req_id=5, during=lambda: None):
        run(self.gw.from_air({"jsonrpc": "2.0", "id": req_id, "method": "session/prompt",
                              "params": {"sessionId": "s", "prompt": [{"type": "text", "text": "edit"}]}}))
        during()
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
        self.assertIn(f"only in the shadow copy `{self.sh}/old.txt`", texts(outs))

    def test_sync_errors_reported_next_to_what_was_synced(self):
        outside = Path(_TMP.name) / f"outside{SyncTest.counter}"
        outside.mkdir()
        (self.repo / "linked").symlink_to(outside)  # after the build: as if the user made it during the turn
        (self.sh / "linked").mkdir()
        (self.sh / "linked/x.txt").write_text("agent\n")
        (self.sh / "old.txt").write_text("agent edit\n")
        outs = self.turn()
        self.assertEqual((self.repo / "old.txt").read_text(), "agent edit\n")
        self.assertFalse((outside / "x.txt").exists())
        said = texts(outs)
        self.assertIn("synced to your repo: `old.txt` (edited)", said)
        self.assertIn("sync error: linked/x.txt: path goes through a symlink", said)
        self.assertEqual(outs[-1].msg["result"]["stopReason"], "end_turn")

    def test_corrupt_rules_file_reported_and_edits_still_reported(self):
        path = rules.rules_path(self.repo)
        self.addCleanup(lambda: path.unlink(missing_ok=True))

        def agent_edits_and_rules_file_breaks():
            (self.sh / "old.txt").write_text("agent edit\n")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("{not json")
        said = texts(self.turn(during=agent_edits_and_rules_file_breaks))
        self.assertEqual((self.repo / "old.txt").read_text(), "agent edit\n")
        self.assertIn("synced to your repo: `old.txt` (edited)", said)
        self.assertIn("sync error: user rules", said)

    def test_unknown_or_damaged_placeholder_is_skipped(self):
        (self.sh / "old.txt").write_text("x = <SECRET_999>\n")
        (self.sh / "main.txt").write_text("y = <SECRET_1\n")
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
        self.assertIn("old.txt", texts(self.turn(5)))
        outs = self.turn(6)
        self.assertEqual(texts(outs), "")


class SandboxTest(unittest.TestCase):
    """How the gateway hands the agent its token and home (the bwrap view itself: test_sandbox.py)."""

    def setUp(self):
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        for var in ("MPG_SANDBOX_RO", "MPG_SANDBOX_RW"):
            os.environ.pop(var, None)
        import sandbox
        self.sandbox = sandbox
        self.cache = Path(_TMP.name) / "sbcache"
        self.bin = Path(_TMP.name) / "bin" / "copilot"
        self.bin.parent.mkdir(exist_ok=True)
        self.bin.write_text("#!/bin/sh\n")
        self.bin.chmod(0o755)

    def wrap(self, env):
        real_which = self.sandbox.shutil.which
        with mock.patch.object(self.sandbox.shutil, "which",
                               lambda c: "/usr/bin/bwrap" if c == "bwrap" else real_which(c)):
            return self.sandbox.wrap([str(self.bin), "--acp"], self.cache, env)

    def test_refuses_without_bwrap(self):
        with mock.patch.object(self.sandbox.shutil, "which", lambda c: None):
            with self.assertRaises(self.sandbox.SandboxError):
                self.sandbox.wrap([str(self.bin)], self.cache, {})

    def test_copilot_token_and_home(self):
        argv, env, _ = self.wrap({"GH_TOKEN": "tok123", "GITHUB_TOKEN": "other"})
        self.assertEqual(env["COPILOT_GITHUB_TOKEN"], "tok123")
        self.assertNotIn("GH_TOKEN", env)
        self.assertNotIn("GITHUB_TOKEN", env)
        self.assertEqual(env["COPILOT_HOME"], str(self.cache / "agent/home"))
        self.assertIn("--secret-env-vars=COPILOT_GITHUB_TOKEN,GH_TOKEN,GITHUB_TOKEN", argv)
        self.assertNotIn("tok123", " ".join(argv))


class StubGateway:
    """Fails on every message, like the rules hitting a shape they can't handle."""

    async def from_air(self, msg):
        raise AttributeError("'list' object has no attribute 'get'")

    from_agent = from_air


class ProxyTest(unittest.TestCase):
    """acp_proxy.Router and TrafficLog, with in-memory writers."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(dir=_TMP.name))
        self.log = TrafficLog(self.dir / "logs/traffic.jsonl")
        self.addCleanup(self.log.f.close)
        self.sent = {AIR: [], AGENT: []}

    def router(self, gateway):
        async def to_air(data):
            self.sent[AIR].append(data)

        async def to_agent(data):
            self.sent[AGENT].append(data)
        return Router(gateway, self.log, to_air, to_agent)

    def test_untouched_line_relayed_byte_for_byte(self):
        line = b'{"jsonrpc":"2.0",   "method":"session/update","params":{"sessionId":"x","update":{}}}\n'
        run(self.router(Gateway()).route(AGENT_TO_AIR, line))
        self.assertEqual(self.sent, {AIR: [line], AGENT: []})

    def test_lines_that_are_not_objects_dropped_unless_transparent(self):
        for line in (b'[{"jsonrpc":"2.0","id":1,"method":"session/prompt"}]\n', b"not json\n"):
            run(self.router(Gateway()).route(AIR_TO_AGENT, line))
            self.assertEqual(self.sent, {AIR: [], AGENT: []})
            run(self.router(None).route(AIR_TO_AGENT, line))  # --transparent: relay only
            self.assertEqual(self.sent[AGENT].pop(), line)

    def test_gateway_error_fails_closed_without_hanging_either_side(self):
        router = self.router(StubGateway())
        run(router.route(AGENT_TO_AIR, b'{"jsonrpc":"2.0","id":7,"method":"session/request_permission","params":[1]}\n'))
        run(router.route(AGENT_TO_AIR, b'{"jsonrpc":"2.0","method":"session/update","params":[1]}\n'))
        run(router.route(AGENT_TO_AIR, b'{"jsonrpc":"2.0","id":3,"result":[1]}\n'))
        to_agent = [json.loads(d) for d in self.sent[AGENT]]
        to_air = [json.loads(d) for d in self.sent[AIR]]
        self.assertEqual([(m["id"], "error" in m) for m in to_agent], [(7, True)])  # the request is answered
        self.assertEqual([(m["id"], "error" in m) for m in to_air], [(3, True)])  # Air's request still ends
        self.assertNotIn("[1]", json.dumps(to_air))
        self.assertIn("gateway error, message dropped", (self.dir / "logs/traffic.jsonl").read_text())

    def test_traffic_log_private(self):
        path = self.dir / "logs/traffic.jsonl"
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)

    def test_log_dir_follows_mpg_logs_then_mpg_cache(self):
        with mock.patch.dict(os.environ, {"MPG_LOGS": "/x/logs", "MPG_CACHE": "/y"}):
            self.assertEqual(log_dir(), Path("/x/logs"))
            os.environ["MPG_LOGS"] = ""
            self.assertEqual(log_dir(), Path("/y/logs"))
            os.environ["MPG_CACHE"] = ""
            self.assertEqual(log_dir(), Path.home() / ".cache/mpg/logs")


if __name__ == "__main__":
    unittest.main()
