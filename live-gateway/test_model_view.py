"""Offline tests for bin/model-view (model_view.py): a synthetic gateway-live proxy log and bodies dir in a temporary
MPG_CACHE, shaped like live_mitm writes them (HTTP and WebSocket model calls, a WebSocket upgrade, close and fail
lines, a request that failed closed, a call whose answer was not saved).

    cd live-gateway && python3 -m unittest test_model_view -v
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_TMP = tempfile.TemporaryDirectory(prefix="mpg-model-view-")
os.environ["MPG_CACHE"] = str(Path(_TMP.name) / "cache")  # never the real ~/.cache/mpg
os.environ.pop("MPG_LOGS", None)
sys.path.insert(0, str(Path(__file__).resolve().parent))

import model_view  # noqa: E402

API = "api.individual.githubcopilot.com"


def tearDownModule():
    _TMP.cleanup()


def sse(events: list[dict]) -> bytes:
    return "".join((f"event: {e['type']}\n" if "type" in e else "") + f"data: {json.dumps(e)}\n\n"
                   for e in events).encode()


def message(role: str, text: str) -> dict:
    kind = "output_text" if role == "assistant" else "input_text"
    return {"type": "message", "role": role, "content": [{"type": kind, "text": text}]}


FIRST_INPUT = [message("user", "Is <SECRET_1> strong enough?")]
WS_INPUT = FIRST_INPUT + [message("assistant", "The password is <SECRET_1>."),
                          message("user", "and the stripe key?")]


class ModelViewTest(unittest.TestCase):
    def setUp(self):
        self.logs = Path(tempfile.mkdtemp(dir=_TMP.name)) / "logs"
        self.bodies = self.logs / "live-bodies"
        self.bodies.mkdir(parents=True)
        # Ids are opaque to model_view: these look nothing like the proxy's current format on purpose.
        http_id, upgrade_id, ws_id, refused_id, noresp_id = "p4242-a", "p4242-b", "p4242-c", "p4242-d", "p4242-e"
        entries = [
            {"kind": "start", "port": 1, "telemetry": "block"},
            {"kind": "http", "id": http_id, "host": API, "method": "POST", "path": "/responses", "status": 200,
             "model_call": True, "masked": 1, "placeholders": ["<SECRET_1>"]},
            {"kind": "telemetry", "id": "p4242-t", "host": "telemetry." + API, "status": 200, "items": 2},
            # Copilot's GPT models: WebSocket upgrade (no body, not a model call), then the messages.
            {"kind": "http", "id": upgrade_id, "host": API, "method": "GET", "path": "/responses", "status": 101,
             "model_call": False, "masked": 0, "placeholders": []},
            {"kind": "ws", "id": ws_id, "host": API, "method": "WS", "path": "/responses", "model_call": True,
             "masked": 1, "placeholders": ["<SECRET_1>", "<SECRET_2>"]},
            {"kind": "ws", "host": API, "path": "/responses", "status": 1008,
             "error": "message could not be masked (ValueError)"},
            {"kind": "ws", "host": API, "path": "/responses", "note": "closed"},
            {"kind": "http", "id": refused_id, "host": API, "method": "POST", "path": "/chat/completions",
             "status": 502, "error": "failed closed: ValueError: rules file is unreadable"},
            {"kind": "http", "id": noresp_id, "host": API, "method": "POST", "path": "/responses", "status": 200,
             "model_call": True, "masked": 0, "placeholders": []},
        ]
        self.log = self.logs / "live-20261129-101500-4242.jsonl"
        self.log.write_text("".join(json.dumps({"ts": 1764400000 + i, **e}) + "\n" for i, e in enumerate(entries)))

        self.body(http_id, ".req.json", json.dumps({"model": "gpt-x", "instructions": "You are Copilot.",
                                                    "input": FIRST_INPUT}))
        self.body(http_id, ".resp", sse([
            {"type": "response.created", "response": {"status": "in_progress", "output": []}},
            {"type": "response.completed", "response": {"status": "completed",
                                                        "output": [message("assistant", "The password is <SECRET_1>.")]}},
        ]))
        self.body(ws_id, ".req.json", json.dumps({"type": "response.create", "response": {
            "model": "gpt-ws", "input": WS_INPUT}}))
        # A WebSocket answer: live_mitm appends each upstream message to the .resp as an SSE "data:" block.
        self.body(ws_id, ".resp", "".join(f"data: {json.dumps(m)}\n\n" for m in [
            {"type": "response.output_text.delta", "delta": "It is <SECRET_2>"},
            {"type": "response.completed", "response": {"status": "completed",
                                                        "output": [message("assistant", "It is <SECRET_2>.")]}},
        ]))
        self.body(noresp_id, ".req.json", json.dumps({"model": "gpt-x", "input": [message("user", "thanks")]}))

    def body(self, rid: str, suffix: str, data: str | bytes) -> None:
        (self.bodies / f"{rid}{suffix}").write_bytes(data.encode() if isinstance(data, str) else data)

    def view(self, *args: str) -> str:
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"MPG_LOGS": str(self.logs)}), contextlib.redirect_stdout(out):
            self.assertEqual(model_view.main(["--no-color", *args]), 0)
        return out.getvalue()

    def test_http_and_websocket_calls_with_answers(self):
        out = self.view("--answers")
        # Exactly the three calls the proxy marked: the upgrade, the close/fail lines and the refusal are not calls.
        self.assertIn("model call #3", out)
        self.assertNotIn("model call #4", out)
        self.assertIn("/responses  model=gpt-x  status=200", out)
        self.assertIn("model=gpt-ws", out)
        self.assertIn("Is <SECRET_1> strong enough?", out)
        self.assertIn("The password is <SECRET_1>.", out)       # the HTTP call's SSE answer
        self.assertIn("1 earlier item(s) unchanged", out)       # the WebSocket call resends the conversation
        self.assertIn("and the stripe key?", out)
        self.assertIn("[answer · assistant]\n    It is <SECRET_2>.", out)  # the WebSocket answer
        self.assertIn("(no answer saved for this call)", out)  # the last call's .resp is missing
        self.assertNotIn("MPG_LIVE_LOG_BODIES", out)            # every real call had its body

    def test_refused_requests_are_warnings_not_calls(self):
        out = self.view()
        refused = [ln for ln in out.splitlines() if "failed closed" in ln]
        self.assertEqual(len(refused), 1)
        self.assertIn("POST api.individual.githubcopilot.com/chat/completions  status 502", refused[0])
        self.assertIn("rules file is unreadable", refused[0])
        self.assertNotIn("model call", refused[0])
        self.assertIn("ws api.individual.githubcopilot.com/responses  status 1008: message could not be masked", out)
        self.assertNotIn("closed\n", out)  # the plain close line only with --all

    def test_all_lists_other_traffic(self):
        out = self.view("--all")
        self.assertIn("telemetry: answered locally", out)
        self.assertIn("GET api.individual.githubcopilot.com/responses  status 101", out)
        self.assertIn("ws api.individual.githubcopilot.com/responses  closed", out)
        self.assertIn("model call #3", out)

    def test_list_counts_what_the_view_shows(self):
        out = self.view("--list")
        self.assertIn("   3 model calls    2 errors", out)
        self.assertIn(str(self.log), out)

    def test_last(self):
        out = self.view("--last", "2")
        self.assertNotIn("model call #1", out)
        self.assertIn("model call #2", out)
        self.assertIn("model call #3", out)
        self.assertIn("1 earlier item(s) unchanged", out)  # primed with call #1, so #2 isn't printed in full

    def test_new_skips_what_is_logged(self):
        def stop(_):
            raise KeyboardInterrupt  # end the follow loop after the existing log was read
        with mock.patch.object(model_view.time, "sleep", stop):
            out = self.view("--new")
        self.assertNotIn("model call", out)
        self.assertNotIn("failed closed", out)
        self.assertIn("following…", out)

    def test_no_sessions(self):
        empty = Path(tempfile.mkdtemp(dir=_TMP.name))
        err = io.StringIO()
        with mock.patch.dict(os.environ, {"MPG_LOGS": str(empty)}), contextlib.redirect_stderr(err):
            self.assertEqual(model_view.main(["--no-color"]), 1)
        self.assertIn("no gateway-live logs", err.getvalue())

    def test_log_dir_treats_empty_cache_as_unset(self):
        with mock.patch.dict(os.environ, {"MPG_CACHE": "", "MPG_LOGS": ""}):
            self.assertEqual(model_view.log_dir(), Path.home() / ".cache/mpg/logs")
        with mock.patch.dict(os.environ, {"MPG_CACHE": "/c", "MPG_LOGS": ""}):
            self.assertEqual(model_view.log_dir(), Path("/c/logs"))


class ParseAnswerTest(unittest.TestCase):
    def test_formats(self):
        whole = json.dumps({"output": [message("assistant", "hi <SECRET_1>")]}).encode()
        self.assertEqual(model_view.parse_answer(whole), [("assistant", "hi <SECRET_1>")])
        chat = sse([{"choices": [{"delta": {"content": "a"}}]}, {"choices": [{"delta": {"content": "b"}}]}])
        self.assertEqual(model_view.parse_answer(chat), [("assistant", "ab")])
        ws = "".join(f"data: {json.dumps(m)}\n\n" for m in [
            {"type": "response.output_item.done", "item": {"type": "message", "role": "assistant", "content": "x"}},
            {"type": "response.output_item.done", "item": {"type": "function_call", "name": "bash",
                                                           "arguments": json.dumps({"command": "ls"})}}]).encode()
        self.assertEqual(model_view.parse_answer(ws), [("assistant", "x"), ("tool call: bash", "$ ls")])
        self.assertEqual(model_view.parse_answer(b"not json"), [("answer", "not json")])


if __name__ == "__main__":
    unittest.main()
