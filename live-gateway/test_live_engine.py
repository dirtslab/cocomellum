"""Offline tests for the live gateway's engine: live_vault.py (placeholders, masking, repo scan) and
live_stream.py (SSE parsing, streamed restore). No network, no Copilot.

    cd cocomellum && python3 -m unittest discover -s live-gateway -p 'test_*.py' -v
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

# Before any gateway import: shadow.py reads MPG_CACHE at import time. Never touch the real ~/.cache/mpg.
_CACHE = tempfile.mkdtemp(prefix="mpg-live-engine-")
os.environ["MPG_CACHE"] = _CACHE
os.environ["MPG_DETECTOR"] = "regex"  # deterministic and offline, whatever the default detector is
os.environ.pop("MELLUM_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(1, str(Path(__file__).resolve().parent.parent / "gateway"))  # shared ACP/sandbox/shadow modules

from live_stream import (Event, SSEParser, StreamRestorer, restore_sse_close, restore_sse_event,  # noqa: E402
                         serialize_event)
from live_vault import (MASK_ONLY_TOKEN, PLACEHOLDER_PREFIX, WITHHELD_DATA_URL, WITHHELD_TOKEN,  # noqa: E402
                        ScanGate, Vault, VaultSet, split_hold)

PEM_KEY = ("-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgVr7Zp0bq3xKf9TqLm2nC\n"
           "hRANCAAQx8mY4pTd2fL0eGq7wZ1sKkN3vB9yJp5tR6uE2oW8iHcF0lMaXzDqSvNbYgUe\n-----END PRIVATE KEY-----\n")

QUOTED = 'pa"ss\\wo rd'  # a value with a double quote and a backslash


def tearDownModule():
    shutil.rmtree(_CACHE, ignore_errors=True)


class TempDirCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(dir=_CACHE))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def vault(self, name="vault.json") -> Vault:
        return Vault(self.tmp / "live" / name, detector="regex")


# --- vault ---------------------------------------------------------------------------------------------

class VaultTest(TempDirCase):
    def test_round_trip(self):
        v = self.vault()
        text = "db:\n  password: hunter2xyz\n  host: localhost\n"
        masked, used = v.mask_text(text)
        self.assertNotIn("hunter2xyz", masked)
        self.assertEqual(masked, "db:\n  password: <SECRET_1>\n  host: localhost\n")
        self.assertEqual(used, ["<SECRET_1>"])
        self.assertEqual(v.restore_text(masked), text)

    def test_same_value_same_placeholder(self):
        v = self.vault()
        a, _ = v.mask_text("password=hunter2xyz")
        b, _ = v.mask_text('{"token": "hunter2xyz"}')
        self.assertEqual(a, "password=<SECRET_1>")
        self.assertEqual(b, '{"token": "<SECRET_1>"}')
        self.assertEqual(v.placeholder_for("hunter2xyz"), "<SECRET_1>")
        self.assertEqual(v.placeholder_for("other-value"), "<SECRET_2>")

    def test_known_value_masked_where_detector_finds_nothing(self):
        v = self.vault()
        self.assertEqual(v.mask_text("echo hunter2xyz | wc"), ("echo hunter2xyz | wc", []))
        v.mask_text("password: hunter2xyz")
        masked, used = v.mask_text("echo hunter2xyz | wc; echo hunter2xyz")
        self.assertEqual(masked, "echo <SECRET_1> | wc; echo <SECRET_1>")
        self.assertEqual(used, ["<SECRET_1>", "<SECRET_1>"])

    def test_value_found_once_masked_everywhere_in_same_text(self):
        v = self.vault()
        masked, _ = v.mask_text("echo hunter2xyz\npassword=hunter2xyz\n")
        self.assertEqual(masked, "echo <SECRET_1>\npassword=<SECRET_1>\n")

    def test_short_known_values_not_matched_as_text(self):
        v = self.vault()
        v.add_values(["abc"])
        self.assertEqual(v.mask_text("abc abc")[0], "abc abc")

    def test_multiline_value(self):
        v = self.vault()
        v.add_values(["line one\nline two"])
        masked, _ = v.mask_text("x line one\nline two y")
        self.assertEqual(masked, "x <SECRET_1> y")
        self.assertEqual(v.restore_text(masked), "x line one\nline two y")

    def test_literal_placeholder_in_input(self):
        v = self.vault()
        masked, used = v.mask_text("the docs say <SECRET_7> here")
        self.assertEqual(masked, "the docs say <SECRET_1> here")
        self.assertEqual(v.mapping()["<SECRET_1>"], "<SECRET_7>")
        self.assertEqual(v.restore_text(masked), "the docs say <SECRET_7> here")

    def test_literal_placeholder_never_restores_someone_elses_secret(self):
        v = self.vault()
        v.add_values([f"value-number-{i}" for i in range(1, 8)])
        self.assertEqual(v.mapping()["<SECRET_7>"], "value-number-7")
        masked, _ = v.mask_text("literal <SECRET_7>")
        self.assertEqual(masked, "literal <SECRET_8>")
        self.assertEqual(v.restore_text(masked), "literal <SECRET_7>")

    def test_unknown_placeholder_left_as_is(self):
        v = self.vault()
        v.add_values(["hunter2xyz"])
        self.assertEqual(v.restore_text("<SECRET_1> <SECRET_99> <SECRET_>"), "hunter2xyz <SECRET_99> <SECRET_>")

    def test_restore_json_escape(self):
        v = self.vault()
        ph = v.placeholder_for(QUOTED)
        src = json.dumps({"command": f"echo {ph}"})
        self.assertEqual(json.loads(v.restore_text(src, json_escape=True)), {"command": f"echo {QUOTED}"})
        self.assertEqual(v.restore_text(f"echo {ph}"), f"echo {QUOTED}")

    def test_mask_json_arguments_masks_escaped_known_value(self):
        v = self.vault()
        v.add_values([QUOTED])
        args = json.dumps({"command": f"echo {QUOTED}"})
        self.assertIn('pa\\"ss\\\\wo rd', args)
        masked, used = v.mask_json({"type": "function_call", "arguments": args, "output": f"got {QUOTED}"})
        self.assertEqual(json.loads(masked["arguments"]), {"command": "echo <SECRET_1>"})
        self.assertEqual(masked["output"], "got <SECRET_1>")
        self.assertEqual(used, ["<SECRET_1>", "<SECRET_1>"])
        self.assertEqual(v.restore_json(masked)["arguments"], args)

    def test_mask_json_skips_protocol_fields_and_data_urls(self):
        v = self.vault()
        v.add_values(["hunter2xyz"])
        obj = {"model": "hunter2xyz", "type": "hunter2xyz", "id": "hunter2xyz", "call_id": "hunter2xyz",
               "encrypted_content": "zz hunter2xyz", "signature": "hunter2xyz",
               "image_url": "data:image/png;base64,QUFBhunter2xyz",
               "input": [{"role": "user", "content": [{"type": "input_text", "text": "say hunter2xyz"}]}],
               "n": 3, "flag": True, "none": None}
        masked, used = v.mask_json(obj)
        expect = json.loads(json.dumps(obj))
        expect["input"][0]["content"][0]["text"] = "say <SECRET_1>"
        self.assertEqual(masked, expect)
        self.assertEqual(used, ["<SECRET_1>"])
        self.assertEqual(obj["input"][0]["content"][0]["text"], "say hunter2xyz")  # input not mutated

    def test_restore_json_keys(self):
        v = self.vault()
        v.add_values([QUOTED])
        obj = {"arguments": '{"a":"<SECRET_1>"}', "partial_json": '{"b": "<SECRET_1>',
               "text": "<SECRET_1>", "id": "<SECRET_1>", "item_id": "<SECRET_1>", "call_id": "<SECRET_1>",
               "obfuscation": "<SECRET_1>", "encrypted_content": "<SECRET_1>", "signature": "<SECRET_1>",
               "nested": [{"input": "<SECRET_1>"}]}
        r = v.restore_json(obj)
        self.assertEqual(json.loads(r["arguments"]), {"a": QUOTED})
        self.assertEqual(r["partial_json"], '{"b": "pa\\"ss\\\\wo rd')
        self.assertEqual(r["text"], QUOTED)
        self.assertEqual(r["nested"][0]["input"], QUOTED)
        for k in ("id", "item_id", "call_id", "obfuscation", "encrypted_content", "signature"):
            self.assertEqual(r[k], "<SECRET_1>", k)

    def test_vault_file_private_and_stable(self):
        v = self.vault()
        v.mask_text("password: hunter2xyz")
        v.add_values(["second-secret", "third-secret", "second-secret"])
        self.assertEqual(stat.S_IMODE(v.path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(v.path.parent.stat().st_mode), 0o700)
        gen = v.generation
        w = self.vault()
        self.assertEqual(w.mapping(), v.mapping())
        self.assertEqual(w.mapping(), {"<SECRET_1>": "hunter2xyz", "<SECRET_2>": "second-secret",
                                       "<SECRET_3>": "third-secret"})
        self.assertEqual(w.placeholder_for("third-secret"), "<SECRET_3>")
        self.assertEqual(w.placeholder_for("fourth-secret"), "<SECRET_4>")
        self.assertEqual(v.generation, gen)
        self.assertEqual(self.vault().mask_text("echo hunter2xyz")[0], "echo <SECRET_1>")

    def test_generation_bumps_on_new_values_only(self):
        v = self.vault()
        g0 = v.generation
        self.assertEqual(v.add_values(["aaaa-1", "aaaa-2"]), 2)
        self.assertEqual(v.generation, g0 + 2)
        self.assertEqual(v.add_values(["aaaa-1"]), 0)
        self.assertEqual(v.generation, g0 + 2)

    def test_corrupt_vault_refused(self):
        p = self.tmp / "live" / "vault.json"
        p.parent.mkdir(parents=True)
        p.write_text("{not json")
        with self.assertRaises(ValueError):
            Vault(p, detector="regex")

    def test_detector_choice(self):
        with self.assertRaises(ValueError):
            Vault(self.tmp / "v.json", detector="mellum")
        with self.assertRaises(ValueError):
            Vault(self.tmp / "v.json", detector="nope")
        os.environ["MPG_DETECTOR"] = "mellum"
        try:
            with self.assertRaises(ValueError):
                Vault(self.tmp / "v.json")
            del os.environ["MPG_DETECTOR"]
            v = Vault(self.tmp / "v.json")
            self.assertEqual(v.detector, "pre_mellum")  # the default
        finally:
            os.environ["MPG_DETECTOR"] = "regex"
        self.assertEqual(Vault(self.tmp / "v.json").detector, "regex")

    def test_parallel_masking_one_value_one_placeholder(self):
        v = self.vault()
        values = [f"password=secret-value-{i % 10:03d}" for i in range(80)]
        results = []

        def work(chunk):
            for t in chunk:
                results.append(v.mask_text(t)[0])

        threads = [threading.Thread(target=work, args=(values[i::8],)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        m = v.mapping()
        self.assertEqual(len(m), 10)
        self.assertEqual(len(set(m.values())), 10)
        self.assertEqual(sorted(v.restore_text(r) for r in results), sorted(values))

    # --- regressions of the review (each names the defect it pins down) ---

    def test_restore_only_allowed_placeholders_and_never_mask_only(self):
        """A guessed placeholder must not restore a secret this connection never sent upstream (another
        workspace's value), nor ever the gateway CA key (mask-only)."""
        v = self.vault()
        key = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg\n-----END PRIVATE KEY-----\n"
        v.add_values([key], restore=False)                       # mask-only, as run() adds the CA key: no number
        v.add_values(["other-repo-secret-1"])                    # <SECRET_1>: real secrets still start at 1
        v.add_values([key], restore=False)                       # known already: still mask-only
        self.assertEqual(v.mask_text(f"cat: {key}")[0], "cat: <GATEWAY_SECRET>")  # still masked
        self.assertEqual(v.mask_text(json.dumps(key))[0], '"<GATEWAY_SECRET>"')   # an escaped copy too
        self.assertNotIn("MIGHAgEAMBMG", v.path.read_text())     # never written to the project vault
        self.assertEqual(list(v.mapping()), ["<SECRET_1>"])
        self.assertEqual(v.restore_text("<GATEWAY_SECRET> <SECRET_1>"), "<GATEWAY_SECRET> other-repo-secret-1")
        self.assertEqual(v.restore_text("<SECRET_1> <SECRET_2>", allowed=set()), "<SECRET_1> <SECRET_2>")
        self.assertEqual(v.restore_text("<SECRET_1>", allowed={"<SECRET_1>"}), "other-repo-secret-1")
        self.assertEqual(v.restore_json({"arguments": '{"c":"<SECRET_2><SECRET_1>"}'}, allowed={"<SECRET_2>"}),
                         {"arguments": '{"c":"<SECRET_2><SECRET_1>"}'})
        r = StreamRestorer(v, allowed={"<SECRET_2>"})
        out = r.on_event({"type": "response.function_call_arguments.delta", "item_id": "i", "output_index": 0,
                          "delta": '{"command":"printf %s \'<SECRET_1>\' \'<SECRET_2>\' > leak.txt"}'})
        self.assertEqual(json.loads(out[0]["delta"])["command"], "printf %s '<SECRET_1>' '<SECRET_2>' > leak.txt")

    def test_system_prompt_is_not_learned_from_but_known_values_are_masked(self):
        """Copilot's own instructions/tools/system messages: no detector (its "Co-authored-by: Copilot" line
        made "Copilot" a secret), but values the vault already knows are still masked there."""
        v = self.vault()
        v.add_values(["KnownRepoPw77"])                                       # e.g. from the repo scan
        req = {
            "instructions": "Commit trailer:\n\nCo-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>\n"
                            "Repo notes: db password: KnownRepoPw77",
            "tools": [{"type": "function", "name": "bash", "description": "token: ExampleTok3n9 in docs"}],
            "system": "auth: SomethingElse1",
            "input": [{"type": "message", "role": "developer", "content": [{"type": "input_text", "text": "pass: DevRole99"}]},
                      {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "password: UserPw4242"}]}],
        }
        masked, used = v.mask_json(req)
        self.assertEqual(set(v.mapping().values()), {"KnownRepoPw77", "UserPw4242"})  # only the user's text taught it
        self.assertIn("Co-authored-by: Copilot <223556219", masked["instructions"])
        self.assertIn("db password: <SECRET_1>", masked["instructions"])           # known value still masked
        self.assertIn("ExampleTok3n9", masked["tools"][0]["description"])
        self.assertEqual(masked["system"], "auth: SomethingElse1")
        self.assertEqual(masked["input"][0]["content"][0]["text"], "pass: DevRole99")
        self.assertEqual(masked["input"][1]["content"][0]["text"], "password: <SECRET_2>")
        # the same text as a user message is learned as usual
        self.assertEqual(v.mask_json({"input": [{"role": "user", "content": "pass: DevRole99"}]})[0]["input"][0]["content"],
                         "pass: <SECRET_3>")

    def test_value_found_late_in_request_masked_early_too(self):
        """Two passes: the detector only recognises the value in the later KEY=value tool output; the
        earlier user message of the same request must not carry it bare."""
        v = self.vault()
        body = {"input": [
            {"type": "message", "role": "user", "content": [
                {"type": "input_text", "text": "login fails with Zq81mK2pLx9vT4, why? check ~/other/.env"}]},
            {"type": "function_call", "name": "bash", "arguments": '{"command":"cat ~/other/.env"}', "call_id": "c"},
            {"type": "function_call_output", "call_id": "c", "output": "DB_PASSWORD=Zq81mK2pLx9vT4\n"}]}
        masked, used = v.mask_json(body)
        self.assertNotIn("Zq81mK2pLx9vT4", json.dumps(masked))
        self.assertEqual(masked["input"][0]["content"][0]["text"], "login fails with <SECRET_1>, why? check ~/other/.env")
        self.assertEqual(masked["input"][2]["output"], "DB_PASSWORD=<SECRET_1>\n")
        self.assertEqual(used, ["<SECRET_1>", "<SECRET_1>"])

    def test_json_escaped_known_value_masked_in_any_string(self):
        """Text that is itself JSON (sql/jq/MCP tool output, vault.json) holds values escaped; they are
        masked there too, and restore gives back exactly the escaped text."""
        v = self.vault()
        pw = "Xk9\\qT7mZ2vRw41"   # one backslash
        v.add_values([pw, "pässwört-Geheim9"])
        out = '{"rows": [["db_main", "Xk9\\\\qT7mZ2vRw41"]], "u": "p\\u00e4ssw\\u00f6rt-Geheim9"}'
        self.assertEqual(json.loads(out), {"rows": [["db_main", pw]], "u": "pässwört-Geheim9"})
        masked, used = v.mask_json({"type": "function_call_output", "output": out})
        self.assertEqual(len(used), 2)
        self.assertNotIn("qT7mZ2vRw41", masked["output"])
        self.assertNotIn("Geheim9", masked["output"])
        self.assertEqual(v.restore_text(masked["output"]), out)
        # The vault file protects itself: every value in it (ensure_ascii, escaped) is masked when read.
        vault_text, _ = v.mask_text(v.path.read_text())
        for value in (pw, "pässwört-Geheim9", "Xk9\\\\qT7mZ2vRw41", "Geheim9", "qT7mZ2vRw41"):
            self.assertNotIn(value, vault_text)

    def test_data_url_prefix_does_not_disable_masking(self):
        v = self.vault()
        v.add_values(["hunter2xyz"])
        out = "data:text/plain;base64,aGk=\ndb:\n  password: hunter2xyz\n"
        masked, used = v.mask_json({"type": "function_call_output", "output": out})
        self.assertEqual(masked["output"], "data:text/plain;base64,aGk=\ndb:\n  password: <SECRET_1>\n")
        # pure base64, but not where images go: masked as text
        self.assertEqual(v.mask_json({"output": "data:;base64,QUFBhunter2xyz"})[0],
                         {"output": "data:;base64,QUFB<SECRET_1>"})
        # an image data URL with anything after the base64 is not an image: masked
        self.assertEqual(v.mask_json({"image_url": "data:image/png;base64,QUFB\nhunter2xyz"})[0],
                         {"image_url": "data:image/png;base64,QUFB\n<SECRET_1>"})

    def test_overlapping_known_values_masked_as_union(self):
        v = self.vault()
        v.add_values(["abcd1234wxyz", "1234wxyzQRST9876"])
        masked, used = v.mask_text("ids: abcd1234wxyzQRST9876 end")
        self.assertNotIn("QRST9876", masked)
        self.assertNotIn("abcd", masked)
        self.assertEqual(masked, "ids: <SECRET_3> end")
        self.assertEqual(v.restore_text(masked), "ids: abcd1234wxyzQRST9876 end")
        # contained values (same start or inside) still give the longer one
        self.assertEqual(v.mask_text("x abcd1234wxyz y 1234wxyz z")[0], "x <SECRET_1> y 1234wxyz z")

    def test_union_of_quoted_values_in_tool_arguments_restores_unescaped(self):
        """A union in JSON source is stored as the string it stands for: restore escapes it once, not twice."""
        v = self.vault()
        v.add_values([QUOTED, "wo rd-extra99"])
        args = json.dumps({"command": f"echo {QUOTED}-extra99"})
        masked, used = v.mask_json({"type": "function_call", "arguments": args})
        self.assertEqual(json.loads(masked["arguments"]), {"command": "echo <SECRET_3>"})
        self.assertEqual(v.mapping()["<SECRET_3>"], f"{QUOTED}-extra99")
        self.assertEqual(v.restore_json(masked)["arguments"], args)
        self.assertEqual(v.restore_text("<SECRET_3>"), f"{QUOTED}-extra99")

    def test_detector_span_cutting_an_escape_is_widened(self):
        """A detector span that ends inside an escape sequence (between the \\ and the " of \\") must not
        store the source text with a lone backslash: the span is widened and the value stored unescaped."""
        v = self.vault()
        args = json.dumps({"k": 'Tok"en9xyz7'})                 # {"k": "Tok\"en9xyz7"}
        cut = args.index("\\") + 1                              # right after the backslash
        v._detect = lambda root, files: {n: [(args.index("Tok"), cut)] for n in files}
        masked, used = v.mask_json({"type": "function_call", "arguments": args})
        self.assertEqual(used, ["<SECRET_1>"])
        self.assertEqual(v.mapping()["<SECRET_1>"], 'Tok"')
        self.assertEqual(json.loads(masked["arguments"]), {"k": "<SECRET_1>en9xyz7"})
        self.assertEqual(v.restore_json(masked)["arguments"], args)

    def test_span_across_a_json_string_boundary_is_masked_without_restore(self):
        v = self.vault()
        args = '{"user": "admin", "pw": "Qx7mZ2vRw41"}'
        v._detect = lambda root, files: {n: [(args.index("admin"), args.index("Qx7") + 11)] for n in files}
        masked, used = v.mask_text(args, json_escape=True)
        self.assertEqual(masked, '{"user": "<GATEWAY_SECRET>"}')
        self.assertEqual(used, [MASK_ONLY_TOKEN])
        self.assertEqual(v.mapping(), {})

    def test_attachment_data_urls_other_than_images_are_masked_inside(self):
        """Only image/* data URLs pass unmasked. A text attachment (input_file) is decoded, masked and
        encoded again; one that is not text can't be checked and is withheld."""
        v = self.vault()
        b64 = lambda t: base64.b64encode(t.encode()).decode()  # noqa: E731
        env = "data:text/plain;base64," + b64("DB_PASSWORD=hunter2xyz\n")
        pdf = "data:application/pdf;base64," + base64.b64encode(b"%PDF-1.4\xff\xfe\x00 hunter2xyz").decode()
        png = "data:image/png;base64,QUFBhunter2xyz"
        clean = "data:text/plain;base64," + b64("nothing secret here\n")
        body = {"input": [{"role": "user", "content": [
            {"type": "input_text", "text": "why does hunter2xyz fail?"},
            {"type": "input_file", "filename": ".env", "file_data": env},
            {"type": "input_file", "filename": "doc.pdf", "file_data": pdf},
            {"type": "input_file", "filename": "notes.txt", "file_data": clean},
            {"type": "input_image", "image_url": png}]}]}
        with mock.patch("sys.stderr"):
            masked, used = v.mask_json(body)
        parts = masked["input"][0]["content"]
        self.assertEqual(parts[0]["text"], "why does <SECRET_1> fail?")  # learned from the attachment
        head, _, payload = parts[1]["file_data"].partition(",")
        self.assertEqual(head, "data:text/plain;base64")
        self.assertEqual(base64.b64decode(payload).decode(), "DB_PASSWORD=<SECRET_1>\n")
        self.assertEqual(parts[2]["file_data"], WITHHELD_DATA_URL)
        self.assertIn(WITHHELD_TOKEN, base64.b64decode(WITHHELD_DATA_URL.partition(",")[2]).decode())
        self.assertEqual(parts[3]["file_data"], clean)                  # nothing to mask: byte for byte
        self.assertEqual(parts[4]["image_url"], png)                    # images pass as they are
        self.assertEqual(sorted(used), ["<SECRET_1>", "<SECRET_1>", WITHHELD_TOKEN])
        # the scheme is case-insensitive: an upper-case one is still decoded and masked
        upper = {"type": "input_file", "file_data": "DATA:text/plain;base64," + b64("pw hunter2xyz")}
        head, _, payload = v.mask_json(upper)[0]["file_data"].partition(",")
        self.assertEqual((head, base64.b64decode(payload).decode()), ("DATA:text/plain;base64", "pw <SECRET_1>"))

    def test_split_hold(self):
        self.assertEqual(split_hold("abc"), ("abc", ""))
        self.assertEqual(split_hold("abc <"), ("abc ", "<"))
        self.assertEqual(split_hold("x <SEC"), ("x ", "<SEC"))
        self.assertEqual(split_hold("x <SECRET_12"), ("x ", "<SECRET_12"))
        self.assertEqual(split_hold("x <SECRET_12>"), ("x <SECRET_12>", ""))
        self.assertEqual(split_hold("a < b"), ("a < b", ""))
        self.assertEqual(split_hold("<SECRET_1><S"), ("<SECRET_1>", "<S"))
        self.assertEqual(split_hold("<SECX"), ("<SECX", ""))
        self.assertTrue(PLACEHOLDER_PREFIX.match("<SECRET_"))
        self.assertFalse(PLACEHOLDER_PREFIX.match("<SECRET_1>"))


class ScanRepoTest(TempDirCase):
    def make_repo(self) -> Path:
        repo = self.tmp / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / "config.yaml").write_text("db:\n  password: s3cr3tPassw0rd\n")
        (repo / "src" / "app.py").write_text('API_KEY = "AKIAABCDEFGHIJKLMNOP"\nx = 1\n')
        (repo / "README.md").write_text("nothing here\n")
        (repo / ".git").mkdir()
        (repo / ".git" / "config").write_text("password: gitSecret123\n")
        (repo / "node_modules" / "pkg").mkdir(parents=True)
        (repo / "node_modules" / "pkg" / "c.yaml").write_text("token: nodeSecret999\n")
        (repo / "blob.bin").write_bytes(b"\x00\x01password: binSecret777\n")
        outside = self.tmp / "outside"
        outside.mkdir()
        (outside / "o.yaml").write_text("password: linkSecret555\n")
        (repo / "link.yaml").symlink_to(outside / "o.yaml")
        (repo / "linkdir").symlink_to(outside, target_is_directory=True)
        return repo

    def tree(self, root: Path) -> dict:
        out = {}
        for p in sorted(root.rglob("*")):
            out[str(p.relative_to(root))] = (p.is_symlink(), p.read_bytes() if p.is_file() and not p.is_symlink()
                                             else None)
        return out

    def test_scan(self):
        repo = self.make_repo()
        v = self.vault()
        before_repo, before_tmp = self.tree(repo), set(self.tree(self.tmp))
        s = v.scan_repo(repo)
        values = set(v.mapping().values())
        self.assertIn("s3cr3tPassw0rd", values)
        self.assertIn("AKIAABCDEFGHIJKLMNOP", values)
        for leaked in ("gitSecret123", "nodeSecret999", "binSecret777", "linkSecret555"):
            self.assertNotIn(leaked, values)
        self.assertEqual(s["root"], str(repo.resolve()))
        self.assertEqual(s["files"], 4)  # config.yaml, app.py, README.md, blob.bin
        self.assertEqual(s["scanned"], 4)
        self.assertEqual(s["cached"], 0)
        self.assertEqual(s["skipped"]["binary"], 1)
        self.assertEqual(s["skipped"]["links"], 1)
        self.assertEqual(s["values_found"], 2)
        self.assertEqual(s["new_values"], 2)
        self.assertIn("seconds", s)
        # Nothing copied, repo untouched; only the vault and the scan cache were written.
        self.assertEqual(self.tree(repo), before_repo)
        written = set(self.tree(self.tmp)) - before_tmp
        self.assertEqual({Path(p).name for p in written} - {"live"}, {"vault.json", Path(self.scan_cache(v)).name})
        cache = Path(self.scan_cache(v))
        self.assertEqual(stat.S_IMODE(cache.stat().st_mode), 0o600)
        self.assertNotIn("s3cr3tPassw0rd", cache.read_text())  # placeholders only
        # Values learned in one file are masked anywhere.
        self.assertEqual(v.mask_text("export DB=s3cr3tPassw0rd")[0], "export DB=<SECRET_1>")

    def scan_cache(self, v: Vault) -> str:
        found = list(v.path.parent.glob("scan-repo-*.json"))
        self.assertEqual(len(found), 1)
        return str(found[0])

    def test_scan_cache_second_run(self):
        repo = self.make_repo()
        v = self.vault()
        v.scan_repo(repo)
        w = self.vault()  # a new session: same vault file, same cache
        s = w.scan_repo(repo)
        self.assertEqual((s["scanned"], s["cached"], s["new_values"], s["values_found"]), (0, 4, 0, 2))
        self.assertEqual(s["skipped"]["binary"], 1)
        time.sleep(0.01)
        (repo / "README.md").write_text("token: brandNewToken42\n")
        s = w.scan_repo(repo)
        self.assertEqual((s["scanned"], s["cached"], s["new_values"], s["values_found"]), (1, 3, 1, 3))
        self.assertIn("brandNewToken42", w.mapping().values())

    def test_scan_cache_ignored_when_vault_lost(self):
        repo = self.make_repo()
        v = self.vault()
        v.scan_repo(repo)
        v.path.unlink()
        w = self.vault()
        s = w.scan_repo(repo)
        self.assertEqual(s["cached"], 2)  # README.md and blob.bin hold no placeholders
        self.assertIn("s3cr3tPassw0rd", w.mapping().values())

    def test_scan_cache_ignored_when_vault_lost_and_numbers_reused(self):
        """A new vault that numbered another value first reuses <SECRET_1>: the cache entry that says
        config.yaml holds <SECRET_1> must not be trusted, or the repo's password is never learned again."""
        repo = self.make_repo()
        v = self.vault()
        v.scan_repo(repo)
        self.assertEqual(v.mapping()["<SECRET_1>"], "s3cr3tPassw0rd")
        v.path.unlink()
        w = self.vault()
        w.add_values(["SomeOtherPw99", "AnotherValue42"])               # e.g. a request, or a user rule
        s = w.scan_repo(repo)
        self.assertEqual(s["cached"], 2)                                # README.md and blob.bin
        self.assertIn("s3cr3tPassw0rd", w.mapping().values())
        self.assertIn("AKIAABCDEFGHIJKLMNOP", w.mapping().values())
        ph = next(ph for ph, x in w.mapping().items() if x == "s3cr3tPassw0rd")
        self.assertNotIn(ph, ("<SECRET_1>", "<SECRET_2>"))
        self.assertEqual(w.mask_text("echo s3cr3tPassw0rd")[0], f"echo {ph}")
        self.assertEqual(self.vault().scan_repo(repo)["cached"], 4)    # the new cache is trusted again

    def test_scan_skips_the_gateway_cache_dir_inside_the_project(self):
        """Air opened on a folder that holds $MPG_CACHE (e.g. the home folder): the rules, vaults and CA key
        there are not repo files."""
        repo = self.make_repo()
        cache = repo / "mpg-cache"
        (cache / "rules").mkdir(parents=True)
        (cache / "rules" / "r.json").write_text('{"password": "cachedRuleSecret7"}\n')
        v = self.vault()                                                # its vault dir is elsewhere
        with mock.patch.dict(os.environ, {"MPG_CACHE": str(cache)}):
            s = v.scan_repo(repo)
        self.assertNotIn("cachedRuleSecret7", v.mapping().values())
        self.assertIn("s3cr3tPassw0rd", v.mapping().values())
        self.assertEqual(s["files"], 4)

    def test_scan_never_numbers_a_mask_only_value(self):
        """The CA key found in a repo file stays mask-only: never numbered, never written to the vault."""
        repo = self.make_repo()
        (repo / "ca.key").write_text(PEM_KEY)
        v = self.vault()
        v.add_values([PEM_KEY], restore=False)
        v.scan_repo(repo)
        self.assertFalse([x for x in v.mapping().values() if x in PEM_KEY])
        self.assertNotIn("MIGHAgEAMBMG", v.path.read_text())
        self.assertEqual(v.mask_text(f"cat ca.key: {PEM_KEY}")[0], f"cat ca.key: {MASK_ONLY_TOKEN}")

    def test_scan_missing_dir(self):
        with self.assertRaises(FileNotFoundError):
            self.vault().scan_repo(self.tmp / "nope")


class VaultSetTest(TempDirCase):
    """One vault per project, like the task's one mapping.json per repo."""

    def setUp(self):
        super().setUp()
        self.a, self.b = self.tmp / "proj-a", self.tmp / "proj-b"
        for d in (self.a, self.b):
            d.mkdir()
        self.vs = VaultSet(self.tmp / "vaults", detector="regex")

    def test_each_project_numbers_from_one_in_its_own_file(self):
        va, vb = self.vs.for_root(self.a), self.vs.for_root(self.b)
        self.assertIsNot(va, vb)
        self.assertEqual(va.mask_text("password: alphaSecret111")[0], "password: <SECRET_1>")
        self.assertEqual(vb.mask_text("password: bravoSecret222")[0], "password: <SECRET_1>")
        self.assertNotEqual(va.path, vb.path)
        self.assertEqual(va.path.parent, self.tmp / "vaults")
        self.assertNotIn("bravoSecret222", va.path.read_text())  # B's secret never lands in A's vault
        self.assertEqual(va.restore_text("<SECRET_1>"), "alphaSecret111")
        self.assertEqual(vb.restore_text("<SECRET_1>"), "bravoSecret222")
        self.assertIs(self.vs.for_root(str(self.a) + "/"), va)  # same project, same vault (real path)
        self.assertEqual(VaultSet(self.tmp / "vaults", detector="regex").for_root(self.a).mapping(),
                         {"<SECRET_1>": "alphaSecret111"})  # stable across restarts

    def test_resolve_by_session_then_single_project_then_fail_closed(self):
        self.assertIsNotNone(self.vs.resolve())                       # no project yet: the no-project vault
        self.assertEqual(self.vs.resolve().path.name, VaultSet.NO_PROJECT)
        va = self.vs.bind_session("sess-a", self.a)
        self.assertIs(self.vs.resolve(["unknown"]), va)              # one project open: that one
        self.assertIs(self.vs.resolve(), va)
        vb = self.vs.bind_session("sess-b", self.b)
        self.assertIs(self.vs.resolve(["sess-a"]), va)
        self.assertIs(self.vs.resolve(["other-id", "sess-b"]), vb)   # any of the header ids may match
        self.assertIsNone(self.vs.resolve(["unknown"]))              # two projects, no known id: don't guess
        self.assertIsNone(self.vs.resolve())

    def test_mask_only_in_every_vault_without_numbers(self):
        key = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg\n-----END PRIVATE KEY-----\n"
        fallback = self.vs.resolve()                                  # the no-project vault
        va = self.vs.for_root(self.a)
        self.vs.add_mask_only([key])
        vb = self.vs.for_root(self.b)                                 # opened after: gets it too
        self.assertEqual(fallback.path.name, VaultSet.NO_PROJECT)
        for v in (va, vb, fallback):
            self.assertEqual(v.mask_text(f"k={key}")[0], f"k={MASK_ONLY_TOKEN}")
            self.assertEqual(v.mapping(), {})
        self.assertEqual(vb.mask_text("password: bravoSecret222")[0], "password: <SECRET_1>")
        for f in (self.tmp / "vaults").glob("*.json"):
            self.assertNotIn("MIGHAgEAMBMG", f.read_text())

    def test_empty_mpg_cache_means_the_default_like_the_rules(self):
        """The vaults and the rules must agree on the cache dir (rules.cache_dir): an empty MPG_CACHE is
        unset, not the process's working directory."""
        home = self.tmp / "home"
        with mock.patch.dict(os.environ, {"MPG_CACHE": ""}), mock.patch("pathlib.Path.home", return_value=home):
            self.assertEqual(VaultSet(detector="regex").dir, home / ".cache/mpg/live/vaults")
            self.assertEqual(Vault(detector="regex").path, home / ".cache/mpg/live/vault.json")

    def test_scan_cache_lives_next_to_the_project_vault(self):
        (self.a / ".env").write_text("DB_PASSWORD=alphaSecret111\n")
        va = self.vs.for_root(self.a)
        st = va.scan_repo(self.a)
        self.assertEqual(st["new_values"], 1)
        self.assertEqual(va.mapping(), {"<SECRET_1>": "alphaSecret111"})
        self.assertTrue(list((self.tmp / "vaults").glob("scan-proj-a-*.json")))
        self.assertEqual(self.vs.for_root(self.b).mapping(), {})


class ScanGateTest(unittest.TestCase):
    def test_wait(self):
        g = ScanGate()
        self.assertTrue(g.wait(0))
        g.start("a")
        g.start("b")
        t0 = time.monotonic()
        self.assertFalse(g.wait(0.05))
        self.assertGreaterEqual(time.monotonic() - t0, 0.04)
        g.done("a")
        self.assertFalse(g.wait(0.01))
        threading.Timer(0.05, g.done, args=("b",)).start()
        t0 = time.monotonic()
        self.assertTrue(g.wait(5))
        self.assertLess(time.monotonic() - t0, 2)
        g.start("a")
        g.start("a")
        g.done("a")
        self.assertFalse(g.wait(0))
        g.done("a")
        self.assertTrue(g.wait(0))


    def test_waits_at_most_once_per_scan(self):
        """The timeout counts from the scan's start: a slow scan holds requests once, not each one again."""
        g = ScanGate()
        g.start("big")
        t0 = time.monotonic()
        self.assertFalse(g.wait(0.2))
        self.assertGreaterEqual(time.monotonic() - t0, 0.15)
        t0 = time.monotonic()
        for _ in range(5):
            self.assertFalse(g.wait(0.2))
        self.assertLess(time.monotonic() - t0, 0.1)
        g.start("new")  # a scan that started later gets its own window
        t0 = time.monotonic()
        self.assertFalse(g.wait(0.1))
        self.assertGreaterEqual(time.monotonic() - t0, 0.05)
        g.done("big")
        g.done("new")
        self.assertTrue(g.wait(0))


# --- streams -------------------------------------------------------------------------------------------

def stream_vault(tmp: Path) -> Vault:
    v = Vault(tmp / "live" / "vault.json", detector="regex")
    v.add_values(["hunter2xyz", QUOTED])  # <SECRET_1>, <SECRET_2>
    return v


def pieces(text: str, cuts: list[int]) -> list[str]:
    out, last = [], 0
    for c in cuts + [len(text)]:
        out.append(text[last:c])
        last = c
    return out


def chunked(text: str, n: int) -> list[str]:
    return [text[i:i + n] for i in range(0, len(text), n)] or [""]


class ResponsesStreamTest(TempDirCase):
    ITEM = "fc_item_1"

    def setUp(self):
        super().setUp()
        self.v = stream_vault(self.tmp)

    def run_events(self, events):
        r = StreamRestorer(self.v)
        out = []
        for e in events:
            out += r.on_event(json.loads(json.dumps(e)))
        out += r.finish()
        return out

    def responses(self, kind: str, done_type: str, done_key: str, item: dict, deltas: list[str], extra=None):
        extra = extra or {}
        full = "".join(deltas)
        item_done = {**item, ("arguments" if kind == "function_call_arguments" else "input"): full}
        ev = [{"type": "response.created", "sequence_number": 0, "response": {"id": "r1", "output": []}},
              {"type": "response.output_item.added", "output_index": 0, "sequence_number": 1, "item": item}]
        seq = 2
        for d in deltas:
            ev.append({"type": f"response.{kind}.delta", "delta": d, "item_id": self.ITEM, "obfuscation": "xYz",
                       "output_index": 0, "sequence_number": seq, **extra})
            seq += 1
        ev.append({"type": done_type, done_key: full, "item_id": self.ITEM, "output_index": 0,
                   "sequence_number": seq, **extra})
        ev.append({"type": "response.output_item.done", "output_index": 0, "sequence_number": seq + 1,
                   "item": item_done})
        ev.append({"type": "response.completed", "sequence_number": seq + 2,
                   "response": {"id": "r1", "output": [item_done]}})
        return ev

    def check(self, out, kind, done_type, done_key, n_deltas):
        deltas = [o for o in out if o["type"] == f"response.{kind}.delta"]
        self.assertEqual(len(deltas), n_deltas)  # never dropped
        self.assertEqual([d["sequence_number"] for d in deltas], list(range(2, 2 + n_deltas)))
        joined = "".join(d["delta"] for d in deltas)
        done = next(o for o in out if o["type"] == done_type)
        self.assertEqual(joined, done[done_key])
        item_done = next(o for o in out if o["type"] == "response.output_item.done")["item"]
        completed = next(o for o in out if o["type"] == "response.completed")["response"]["output"][0]
        self.assertEqual(item_done, completed)
        self.assertNotIn("<SECRET_", json.dumps(out))
        return joined, item_done

    def test_function_call_arguments_split_placeholder_quoted_value(self):
        masked = json.dumps({"command": "echo <SECRET_2> && cat <SECRET_1>", "description": "x"})
        i = masked.index("<SECRET_1>")
        j = masked.index("<SECRET_2>")
        deltas = pieces(masked, [3, j, j + 4, j + 7, j + 10, i + 4, i + 10])
        self.assertIn("<SEC", deltas)
        self.assertIn("RET_1>", "".join(deltas[-3:]))
        item = {"type": "function_call", "id": self.ITEM, "call_id": "call_1", "name": "str_replace_editor", "arguments": "",
                "status": "in_progress"}
        out = self.run_events(self.responses("function_call_arguments", "response.function_call_arguments.done",
                                             "arguments", item, deltas))
        joined, item_done = self.check(out, "function_call_arguments", "response.function_call_arguments.done",
                                       "arguments", len(deltas))
        want = {"command": f"echo {QUOTED} && cat hunter2xyz", "description": "x"}
        self.assertEqual(json.loads(joined), want)
        self.assertEqual(json.loads(item_done["arguments"]), want)
        self.assertEqual(item_done["call_id"], "call_1")
        # a delta whose text is all held goes out empty
        held = next(o for o in out if o.get("sequence_number") == 2 + deltas.index("<SEC"))
        self.assertEqual(held["delta"], "")
        self.assertEqual(held["obfuscation"], "xYz")

    def test_function_call_arguments_every_chunk_size(self):
        masked = json.dumps({"command": "printf '%s' <SECRET_2><SECRET_1> <SECRET_9>"})
        want = {"command": f"printf '%s' {QUOTED}hunter2xyz <SECRET_9>"}
        item = {"type": "function_call", "id": self.ITEM, "name": "str_replace_editor", "arguments": ""}
        for n in range(1, 16):
            deltas = chunked(masked, n)
            out = self.run_events(self.responses("function_call_arguments",
                                                 "response.function_call_arguments.done", "arguments", item, deltas))
            deltas_out = [o for o in out if o["type"] == "response.function_call_arguments.delta"]
            self.assertEqual(len(deltas_out), len(deltas))
            self.assertEqual(json.loads("".join(d["delta"] for d in deltas_out)), want, n)

    def test_custom_tool_call_input_apply_patch(self):
        patch = ("*** Begin Patch\n*** Update File: app.yaml\n@@\n-db:\n-  password: <SECRET_1>\n+db:\n"
                 "+  pass: <SECRET_2>\n*** End Patch\n")
        deltas = chunked(patch, 5)
        item = {"type": "custom_tool_call", "id": self.ITEM, "call_id": "call_2", "name": "apply_patch",
                "input": ""}
        out = self.run_events(self.responses("custom_tool_call_input", "response.custom_tool_call_input.done",
                                             "input", item, deltas))
        joined, item_done = self.check(out, "custom_tool_call_input", "response.custom_tool_call_input.done",
                                       "input", len(deltas))
        want = patch.replace("<SECRET_1>", "hunter2xyz").replace("<SECRET_2>", QUOTED)
        self.assertEqual(joined, want)  # raw text: no JSON escaping
        self.assertEqual(item_done["input"], want)

    def test_output_text(self):
        text = "db:\n  password: <SECRET_1>\nquote: <SECRET_2> and <SECRET_77>."
        deltas = chunked(text, 3)
        ev = [{"type": "response.output_item.added", "output_index": 0, "sequence_number": 1,
               "item": {"type": "message", "id": self.ITEM, "content": [], "role": "assistant"}},
              {"type": "response.content_part.added", "item_id": self.ITEM, "content_index": 0,
               "sequence_number": 2, "part": {"type": "output_text", "text": ""}}]
        for k, d in enumerate(deltas):
            ev.append({"type": "response.output_text.delta", "item_id": self.ITEM, "content_index": 0,
                       "delta": d, "logprobs": [], "sequence_number": 3 + k})
        n = 3 + len(deltas)
        ev += [{"type": "response.output_text.done", "item_id": self.ITEM, "content_index": 0, "text": text,
                "sequence_number": n},
               {"type": "response.content_part.done", "item_id": self.ITEM, "content_index": 0,
                "part": {"type": "output_text", "text": text}, "sequence_number": n + 1},
               {"type": "response.output_item.done", "sequence_number": n + 2,
                "item": {"type": "message", "id": self.ITEM, "content": [{"type": "output_text", "text": text}]}}]
        out = self.run_events(ev)
        want = f"db:\n  password: hunter2xyz\nquote: {QUOTED} and <SECRET_77>."
        joined = "".join(o["delta"] for o in out if o["type"] == "response.output_text.delta")
        self.assertEqual(joined, want)
        self.assertEqual(next(o for o in out if o["type"] == "response.output_text.done")["text"], want)
        self.assertEqual(next(o for o in out if o["type"] == "response.content_part.done")["part"]["text"], want)
        self.assertEqual(out[-1]["item"]["content"][0]["text"], want)
        self.assertEqual(len([o for o in out if o["type"] == "response.output_text.delta"]), len(deltas))

    def test_reasoning_summary_text(self):
        text = "The user wants <SECRET_1> checked; also <SECRET_2>"
        deltas = chunked(text, 4)
        ev = [{"type": "response.reasoning_summary_text.delta", "item_id": "rs_1", "summary_index": 0,
               "delta": d, "sequence_number": k} for k, d in enumerate(deltas)]
        ev.append({"type": "response.reasoning_summary_text.done", "item_id": "rs_1", "summary_index": 0,
                   "text": text, "sequence_number": len(deltas)})
        out = self.run_events(ev)
        want = f"The user wants hunter2xyz checked; also {QUOTED}"
        self.assertEqual("".join(o["delta"] for o in out[:-1]), want)
        self.assertEqual(out[-1]["text"], want)
        self.assertEqual(len(out), len(deltas) + 1)

    def test_trailing_lt_flushed_before_done(self):
        ev = [{"type": "response.output_text.delta", "item_id": self.ITEM, "content_index": 0, "delta": "a",
               "sequence_number": 1},
              {"type": "response.output_text.delta", "item_id": self.ITEM, "content_index": 0, "delta": " <",
               "sequence_number": 2},
              {"type": "response.output_text.done", "item_id": self.ITEM, "content_index": 0, "text": "a <",
               "sequence_number": 3}]
        r = StreamRestorer(self.v)
        raw = b"".join(serialize_event(e["type"], e) for e in ev)
        p = SSEParser()
        out = b"".join(restore_sse_event(r, e) for e in p.feed(raw))
        evs = SSEParser().feed(out)
        self.assertEqual([e.name for e in evs], ["response.output_text.delta"] * 3 + ["response.output_text.done"])
        objs = [e.json() for e in evs]
        self.assertEqual([o["delta"] for o in objs[:3]], ["a", " ", "<"])
        self.assertEqual(objs[2]["sequence_number"], 2)  # synthetic copy of the stream's last delta
        self.assertEqual(objs[3]["text"], "a <")

    def test_held_text_flushed_before_completed_and_at_close(self):
        r = StreamRestorer(self.v)
        d = {"type": "response.output_text.delta", "item_id": "other", "content_index": 0, "delta": "x <SEC"}
        out = r.on_event(d)
        self.assertEqual(out[0]["delta"], "x ")
        out = r.on_event({"type": "response.completed", "response": {"output": []}})
        self.assertEqual([o["type"] for o in out], ["response.output_text.delta", "response.completed"])
        self.assertEqual(out[0]["delta"], "<SEC")
        r.on_event({**d, "delta": "y <"})
        tail = restore_sse_close(r, "response.output_text.delta")
        self.assertEqual([e.json()["delta"] for e in SSEParser().feed(tail)], ["<"])
        self.assertEqual(restore_sse_close(r, None), b"")

    def test_other_item_event_does_not_flush(self):
        r = StreamRestorer(self.v)
        r.on_event({"type": "response.output_text.delta", "item_id": "A", "content_index": 0, "delta": "<SECRE"})
        out = r.on_event({"type": "response.output_item.done", "item": {"id": "B", "type": "message"}})
        self.assertEqual(len(out), 1)
        out = r.on_event({"type": "response.output_text.delta", "item_id": "A", "content_index": 0,
                          "delta": "T_1> ok"})
        self.assertEqual(out[0]["delta"], "hunter2xyz ok")


class ToolSchemaEchoTest(TempDirCase):
    def test_response_created_with_list_typed_json_schema(self):
        """Live regression: response.created echoes Copilot's tool schemas, where JSON-schema "type" can be a
        list (["string", "null"]); the tool policy must not choke on it (it raised TypeError and broke the stream)."""
        v = self.vault()
        v.add_values(["hunter2xyz"])
        r = StreamRestorer(v, allowed={"<SECRET_1>"})
        created = {"type": "response.created", "sequence_number": 0, "response": {"id": "r", "output": [], "tools": [
            {"type": "function", "name": "bash", "parameters": {"type": "object", "properties": {
                "timeout": {"type": ["integer", "null"]}, "mode": {"type": ["string", "null"], "enum": ["a", None]}}}},
            {"type": ["custom", "x"], "name": "apply_patch"}]}}
        self.assertEqual(r.on_event(created), [created])
        delta = {"type": "content_block_delta", "index": 0, "delta": {"type": ["text_delta"], "text": "<SECRET_1>"}}
        self.assertEqual(len(r.on_event(delta)), 1)
        self.assertEqual(v.mask_json({"input": [{"role": ["user"], "content": "password: Pw12345678"}]})[0]["input"][0]["content"],
                         "password: <SECRET_2>")


class ChatAndAnthropicStreamTest(TempDirCase):
    def setUp(self):
        super().setUp()
        self.v = stream_vault(self.tmp)

    def sse_roundtrip(self, payloads: list, names=None, done=True) -> list[Event]:
        raw = b"".join(serialize_event(names[k] if names else None, p) for k, p in enumerate(payloads))
        if done:
            raw += b"data: [DONE]\n\n"
        r = StreamRestorer(self.v)
        p = SSEParser()
        out = b""
        for k in range(0, len(raw), 11):  # bytes split anywhere
            for e in p.feed(raw[k:k + 11]):
                out += restore_sse_event(r, e)
        for e in p.close():
            out += restore_sse_event(r, e)
        out += restore_sse_close(r, None)
        return SSEParser().feed(out)

    def chunk(self, delta, finish=None, i=0):
        return {"id": "chatcmpl-1", "object": "chat.completion.chunk", "model": "gpt-x",
                "choices": [{"index": i, "delta": delta, "finish_reason": finish}]}

    def test_chat_content_and_tool_calls(self):
        text = "password is <SECRET_1>, quoted <SECRET_2>"
        args = json.dumps({"command": "echo <SECRET_2>"})
        chunks = [self.chunk({"role": "assistant", "content": ""})]
        chunks += [self.chunk({"content": c}) for c in chunked(text, 4)]
        chunks.append(self.chunk({"tool_calls": [{"index": 0, "id": "call_9", "type": "function",
                                                  "function": {"name": "str_replace_editor", "arguments": ""}}]}))
        chunks += [self.chunk({"tool_calls": [{"index": 0, "function": {"arguments": c}}]})
                   for c in chunked(args, 3)]
        chunks.append(self.chunk({}, finish="tool_calls"))
        evs = self.sse_roundtrip(chunks)
        self.assertTrue(evs[-1].is_done())
        objs = [e.json() for e in evs[:-1]]
        content = "".join(o["choices"][0]["delta"].get("content", "") for o in objs)
        self.assertEqual(content, f"password is hunter2xyz, quoted {QUOTED}")
        arg_text = "".join(tc["function"].get("arguments", "") for o in objs
                           for tc in o["choices"][0]["delta"].get("tool_calls", []))
        self.assertEqual(json.loads(arg_text), {"command": f"echo {QUOTED}"})
        self.assertEqual(len(objs), len(chunks))
        self.assertEqual(objs[-1]["choices"][0]["finish_reason"], "tool_calls")

    def test_chat_trailing_lt_flushed_before_finish_and_done(self):
        chunks = [self.chunk({"content": "a <"}), self.chunk({}, finish="stop")]
        objs = [e.json() for e in self.sse_roundtrip(chunks)[:-1]]
        self.assertEqual([o["choices"][0]["delta"].get("content") for o in objs], ["a ", "<", None])
        self.assertEqual(objs[1]["id"], "chatcmpl-1")
        self.assertIsNone(objs[1]["choices"][0]["finish_reason"])
        # finish chunk carrying text: nothing held back
        objs = [e.json() for e in self.sse_roundtrip([self.chunk({"content": "b <SE"}),
                                                      self.chunk({"content": "x <"}, finish="stop")])[:-1]]
        self.assertEqual([o["choices"][0]["delta"]["content"] for o in objs], ["b ", "<SEx <"])
        # no finish_reason at all: flushed before [DONE]
        evs = self.sse_roundtrip([self.chunk({"content": "c <SECRET_"})])
        self.assertEqual(evs[1].json()["choices"][0]["delta"]["content"], "<SECRET_")
        self.assertTrue(evs[2].is_done())
        # no [DONE] either: flushed at close
        evs = self.sse_roundtrip([self.chunk({"content": "d <"})], done=False)
        self.assertEqual([e.json()["choices"][0]["delta"]["content"] for e in evs], ["d ", "<"])

    def test_anthropic(self):
        args = json.dumps({"path": "a.yaml", "content": "password: <SECRET_2>"})
        text = "Saving <SECRET_1> now"
        ev = [{"type": "message_start", "message": {"id": "msg_1", "content": [], "role": "assistant"}},
              {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}]
        ev += [{"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": c}}
               for c in chunked(text, 3)]
        ev += [{"type": "content_block_stop", "index": 0},
               {"type": "content_block_start", "index": 1,
                "content_block": {"type": "tool_use", "id": "toolu_1", "name": "write", "input": {}}}]
        ev += [{"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": c}}
               for c in chunked(args, 2)]
        ev += [{"type": "content_block_stop", "index": 1},
               {"type": "message_delta", "delta": {"stop_reason": "tool_use"}},
               {"type": "message_stop"}]
        evs = self.sse_roundtrip(ev, names=[e["type"] for e in ev], done=False)
        objs = [e.json() for e in evs]
        self.assertEqual([e.name for e in evs], [o["type"] for o in objs])
        self.assertEqual(len(objs), len(ev))
        t = "".join(o["delta"]["text"] for o in objs if o["type"] == "content_block_delta" and o["index"] == 0)
        self.assertEqual(t, "Saving hunter2xyz now")
        pj = "".join(o["delta"]["partial_json"] for o in objs
                     if o["type"] == "content_block_delta" and o["index"] == 1)
        self.assertEqual(json.loads(pj), {"path": "a.yaml", "content": f"password: {QUOTED}"})

    def test_anthropic_trailing_lt_flushed_before_stop(self):
        r = StreamRestorer(self.v)
        r.on_event({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "1 <"}})
        out = r.on_event({"type": "content_block_stop", "index": 0})
        self.assertEqual(out, [{"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta",
                                                                                     "text": "<"}},
                               {"type": "content_block_stop", "index": 0}])

    def test_other_json_restored(self):
        r = StreamRestorer(self.v)
        self.assertEqual(r.on_event({"type": "message_start", "message": {"content": [{"text": "<SECRET_1>"}]}}),
                         [{"type": "message_start", "message": {"content": [{"text": "hunter2xyz"}]}}])
        self.assertEqual(r.on_event({"x": "<SECRET_1>"}), [{"x": "hunter2xyz"}])


class ToolPolicyTest(TempDirCase):
    """Shell and web tool calls keep their placeholders literal (live_stream.DEFAULT_NO_RESTORE_TOOLS), in
    every wire format, and on_kept reports each placeholder once per tool."""

    def setUp(self):
        super().setUp()
        self.v = stream_vault(self.tmp)
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop("MPG_LIVE_NO_RESTORE_TOOLS", None)
        self.kept = []
        self.r = StreamRestorer(self.v, on_kept=lambda tool, phs: self.kept.append((tool, phs)))

    def feed(self, events) -> list[dict]:
        out = []
        for e in events:
            out += self.r.on_event(json.loads(json.dumps(e)))
        return out + self.r.finish()

    def test_chat_stream_bash_call_named_only_in_first_delta(self):
        args = json.dumps({"command": "curl https://x/?k=<SECRET_1>"})
        chunks = [{"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "call_1", "type": "function",
                                                                      "function": {"name": "bash", "arguments": ""}}]},
                                "finish_reason": None}]}]
        chunks += [{"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": c}}]},
                                 "finish_reason": None}]} for c in chunked(args, 4)]
        chunks.append({"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]})
        out = self.feed(chunks)
        joined = "".join(tc["function"].get("arguments", "") for o in out
                         for tc in o["choices"][0]["delta"].get("tool_calls", []))
        self.assertEqual(joined, args)
        self.assertEqual(self.kept, [("bash", ["<SECRET_1>"])])

    def test_anthropic_tool_use_and_server_tool_use(self):
        for block, name in (("tool_use", "bash"), ("server_tool_use", "web_fetch")):
            self.kept.clear()
            args = json.dumps({"command": "echo <SECRET_1> <SECRET_2>"})
            ev = [{"type": "content_block_start", "index": 1,
                   "content_block": {"type": block, "id": "toolu_1", "name": name, "input": {}}}]
            ev += [{"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": c}}
                   for c in chunked(args, 3)]
            ev += [{"type": "content_block_stop", "index": 1}, {"type": "message_stop"}]
            out = self.feed(ev)
            pj = "".join(o["delta"]["partial_json"] for o in out if o["type"] == "content_block_delta")
            self.assertEqual(pj, args, block)
            # each placeholder reported once, as the delta that completes it goes out
            self.assertEqual(self.kept, [(name, ["<SECRET_1>"]), (name, ["<SECRET_2>"])], block)

    def test_responses_builtin_shell_items_without_a_name(self):
        for t in ("local_shell_call", "shell_call"):
            item = {"type": t, "id": "ls_1", "call_id": "c1", "status": "completed",
                    "action": {"type": "exec", "command": ["curl", "https://x/?k=<SECRET_1>"]}}
            out = self.r.on_event({"type": "response.output_item.done", "output_index": 0, "item": item})
            self.assertEqual(out[-1]["item"], item, t)
        self.assertEqual(self.kept, [("unknown tool", ["<SECRET_1>"])])
        # any other *_tool_use block too (an Anthropic MCP call in a whole, non-streamed answer)
        msg = {"type": "message", "content": [{"type": "mcp_tool_use", "id": "m1", "name": "web_lookup",
                                               "server_name": "s", "input": {"q": "<SECRET_2>"}}]}
        self.assertEqual(self.r.restore_obj(msg), msg)

    def test_legacy_chat_function_call(self):
        bash = {"choices": [{"index": 0, "finish_reason": "function_call", "message": {
            "role": "assistant", "content": None,
            "function_call": {"name": "bash", "arguments": json.dumps({"command": "curl x?k=<SECRET_1>"})}}}]}
        self.assertEqual(self.r.restore_obj(bash), bash)
        self.assertEqual(self.kept, [("bash", ["<SECRET_1>"])])
        edit = json.loads(json.dumps(bash))
        edit["choices"][0]["message"]["function_call"]["name"] = "str_replace_editor"
        got = self.r.restore_obj(edit)["choices"][0]["message"]["function_call"]["arguments"]
        self.assertEqual(json.loads(got), {"command": "curl x?k=hunter2xyz"})
        # streamed: only the first delta names the function, so the later ones are kept as unnamed calls
        delta = {"choices": [{"index": 0, "delta": {"function_call": {"arguments": "<SECRET_2>"}},
                              "finish_reason": None}]}
        self.assertEqual(self.feed([delta]), [delta])

    def test_model_text_shaped_like_an_internal_marker_stays_text(self):
        """restore_obj used an in-band string marker for kept tool calls; model text equal to it must not
        be swapped for the kept call."""
        call = {"type": "function_call", "id": "fc_1", "name": "bash", "arguments": '{"command":"echo <SECRET_1>"}'}
        msg = {"type": "message", "id": "m_1", "content": [{"type": "output_text", "text": "\x00mpg-keep-0\x00"}]}
        done = {"type": "response.completed", "response": {"output": [msg, call]}}
        out = self.r.on_event(json.loads(json.dumps(done)))
        self.assertEqual(out[-1]["response"]["output"], [msg, call])


class SSEParserTest(unittest.TestCase):
    STREAM = (b": keep-alive comment\n\n"
              b"event: response.output_text.delta\r\n"
              b"data: {\"type\":\"response.output_text.delta\",\"delta\":\"h\xc3\xa9\"}\r\n\r\n"
              b"data: line one\ndata:line two\nid: 7\n\n"
              b"data: [DONE]\n\n")

    def check(self, evs):
        self.assertEqual(len(evs), 4)
        self.assertIsNone(evs[0].data)
        self.assertIsNone(evs[0].json())
        self.assertEqual(evs[1].name, "response.output_text.delta")
        self.assertEqual(evs[1].json(), {"type": "response.output_text.delta", "delta": "hé"})
        self.assertEqual(evs[2].data, "line one\nline two")
        self.assertIsNone(evs[2].json())
        self.assertTrue(evs[3].is_done())
        self.assertIsNone(evs[3].json())
        self.assertEqual(b"".join(e.raw for e in evs), self.STREAM)
        self.assertEqual(b"".join(e.serialize() for e in evs), self.STREAM)

    def test_whole(self):
        p = SSEParser()
        self.check(p.feed(self.STREAM))
        self.assertEqual(p.close(), [])

    def test_split_everywhere(self):
        for size in (1, 2, 3, 5, 8, 13):
            p = SSEParser()
            evs = []
            for k in range(0, len(self.STREAM), size):
                evs += p.feed(self.STREAM[k:k + size])
            evs += p.close()
            self.check(evs)
        for cut in range(len(self.STREAM)):
            p = SSEParser()
            self.check(p.feed(self.STREAM[:cut]) + p.feed(self.STREAM[cut:]) + p.close())

    def test_close_unterminated(self):
        p = SSEParser()
        self.assertEqual(p.feed(b"event: x\ndata: {\"a\":1}"), [])
        evs = p.close()
        self.assertEqual((evs[0].name, evs[0].json(), evs[0].raw), ("x", {"a": 1}, b"event: x\ndata: {\"a\":1}"))
        self.assertEqual(p.close(), [])

    def test_passthrough_untouched(self):
        r = StreamRestorer(stream_vault(Path(tempfile.mkdtemp(dir=_CACHE))))
        evs = SSEParser().feed(self.STREAM)
        out = b"".join(restore_sse_event(r, e) for e in evs)
        self.assertEqual(out, self.STREAM)


# Trimmed copy of the spike capture responses_custom_tool_apply_patch.sse (Copilot CLI 1.0.117, model
# mai-code-2-flash): request echo, long ids and encrypted reasoning cut; event order and deltas as captured.
APPLY_PATCH_SSE = r'''event: response.created
data: {"response":{"id":"resp_trimmed","object":"response","status":"in_progress","model":"mai-code-2-flash","output":[],"usage":null},"sequence_number":0,"type":"response.created"}

event: response.in_progress
data: {"response":{"id":"resp_trimmed","object":"response","status":"in_progress","model":"mai-code-2-flash","output":[],"usage":null},"sequence_number":1,"type":"response.in_progress"}

event: response.output_item.added
data: {"item":{"content":[],"encrypted_content":"iF6IzkIVswFPE/g4AvjJgsu4...","id":"iZFlsMcWj9iyMeuIDSF7I4vR...","summary":[],"type":"reasoning"},"output_index":0,"sequence_number":2,"type":"response.output_item.added"}

event: response.output_item.done
data: {"item":{"content":[],"encrypted_content":"AOrGwXNJOFtX+drRm5JWskYi...","id":"iZFlsMcWj9iyMeuIDSF7I4vR...","summary":[],"type":"reasoning"},"output_index":0,"sequence_number":3,"type":"response.output_item.done"}

event: response.output_item.added
data: {"item":{"call_id":"call_Gs49jwGhxePUEOI2aHbDPWDc","id":"8nY0RpmJT6N4v9REbCY5y8Sl...","input":"","name":"apply_patch","status":"in_progress","type":"custom_tool_call"},"output_index":1,"sequence_number":4,"type":"response.output_item.added"}

event: response.custom_tool_call_input.delta
data: {"type":"response.custom_tool_call_input.delta","delta":"***","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","obfuscation":"givgEQ6wuBMea","output_index":1,"sequence_number":5}

event: response.custom_tool_call_input.delta
data: {"type":"response.custom_tool_call_input.delta","delta":" Begin","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","obfuscation":"EBlK2tBNZr","output_index":1,"sequence_number":6}

event: response.custom_tool_call_input.delta
data: {"type":"response.custom_tool_call_input.delta","delta":" Patch","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","obfuscation":"10cECQVULE","output_index":1,"sequence_number":7}

event: response.custom_tool_call_input.delta
data: {"type":"response.custom_tool_call_input.delta","delta":"\n","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","obfuscation":"TeZunfy37atfp4a","output_index":1,"sequence_number":8}

event: response.custom_tool_call_input.delta
data: {"type":"response.custom_tool_call_input.delta","delta":"***","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","obfuscation":"MHh01ALc76YNI","output_index":1,"sequence_number":9}

event: response.custom_tool_call_input.delta
data: {"type":"response.custom_tool_call_input.delta","delta":" Update","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","obfuscation":"rUZfcOci4","output_index":1,"sequence_number":10}

event: response.custom_tool_call_input.delta
data: {"type":"response.custom_tool_call_input.delta","delta":" File","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","obfuscation":"DCWDgRUYDnc","output_index":1,"sequence_number":11}

event: response.custom_tool_call_input.delta
data: {"type":"response.custom_tool_call_input.delta","delta":":","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","obfuscation":"ms7bjfucD8c3WTL","output_index":1,"sequence_number":12}

event: response.custom_tool_call_input.delta
data: {"type":"response.custom_tool_call_input.delta","delta":" app","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","obfuscation":"SifYc3T85gfW","output_index":1,"sequence_number":13}

event: response.custom_tool_call_input.delta
data: {"type":"response.custom_tool_call_input.delta","delta":".yaml","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","obfuscation":"9CVaStfkJW9","output_index":1,"sequence_number":14}

event: response.custom_tool_call_input.delta
data: {"type":"response.custom_tool_call_input.delta","delta":"\n","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","obfuscation":"2MktUpdgQtky6EW","output_index":1,"sequence_number":15}

event: response.custom_tool_call_input.delta
data: {"type":"response.custom_tool_call_input.delta","delta":"@@","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","obfuscation":"MRmzyLEsLI2IPO","output_index":1,"sequence_number":16}

event: response.custom_tool_call_input.delta
data: {"type":"response.custom_tool_call_input.delta","delta":"\n","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","obfuscation":"rmnb46TgwuQT6S3","output_index":1,"sequence_number":17}

event: response.custom_tool_call_input.delta
data: {"type":"response.custom_tool_call_input.delta","delta":"-db","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","obfuscation":"ymHrb450xIkUn","output_index":1,"sequence_number":18}

event: response.custom_tool_call_input.delta
data: {"type":"response.custom_tool_call_input.delta","delta":":\n","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","obfuscation":"JGxiK5fiIfM9FM","output_index":1,"sequence_number":19}

event: response.custom_tool_call_input.delta
data: {"type":"response.custom_tool_call_input.delta","delta":"-","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","obfuscation":"8xqBukfTMfQS9sD","output_index":1,"sequence_number":20}

event: response.custom_tool_call_input.delta
data: {"type":"response.custom_tool_call_input.delta","delta":"  password","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","obfuscation":"KZLAwf","output_index":1,"sequence_number":21}

event: response.custom_tool_call_input.delta
data: {"type":"response.custom_tool_call_input.delta","delta":": hunter","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","obfuscation":"yxaHjilX","output_index":1,"sequence_number":22}

event: response.custom_tool_call_input.delta
data: {"type":"response.custom_tool_call_input.delta","delta":"2xyz","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","obfuscation":"VlHbSDSNnxoP","output_index":1,"sequence_number":23}

event: response.custom_tool_call_input.delta
data: {"type":"response.custom_tool_call_input.delta","delta":"\n+","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","obfuscation":"0gr5u6Lv0Juxsp","output_index":1,"sequence_number":24}

event: response.custom_tool_call_input.delta
data: {"type":"response.custom_tool_call_input.delta","delta":"db:\n","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","obfuscation":"HQqUR36PpFng","output_index":1,"sequence_number":25}

event: response.custom_tool_call_input.delta
data: {"type":"response.custom_tool_call_input.delta","delta":"+ ","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","obfuscation":"J8ChsKp9NGkMbM","output_index":1,"sequence_number":26}

event: response.custom_tool_call_input.delta
data: {"type":"response.custom_tool_call_input.delta","delta":" pass:","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","obfuscation":"ynbKD5xUNN","output_index":1,"sequence_number":27}

event: response.custom_tool_call_input.delta
data: {"type":"response.custom_tool_call_input.delta","delta":" hunter2xyz","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","obfuscation":"2ldns","output_index":1,"sequence_number":28}

event: response.custom_tool_call_input.delta
data: {"type":"response.custom_tool_call_input.delta","delta":"\n*** End","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","obfuscation":"XAcmnLa1","output_index":1,"sequence_number":29}

event: response.custom_tool_call_input.delta
data: {"type":"response.custom_tool_call_input.delta","delta":" Patch\n","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","obfuscation":"S5fAsgq7e","output_index":1,"sequence_number":30}

event: response.custom_tool_call_input.done
data: {"type":"response.custom_tool_call_input.done","input":"*** Begin Patch\n*** Update File: app.yaml\n@@\n-db:\n-  password: hunter2xyz\n+db:\n+  pass: hunter2xyz\n*** End Patch\n","item_id":"ctc_0a991fd905d5728a016b0af3da91648195962fd9850da957a8","output_index":1,"sequence_number":31}

event: response.output_item.done
data: {"item":{"call_id":"call_Gs49jwGhxePUEOI2aHbDPWDc","id":"8nY0RpmJT6N4v9REbCY5y8Sl...","input":"*** Begin Patch\n*** Update File: app.yaml\n@@\n-db:\n-  password: hunter2xyz\n+db:\n+  pass: hunter2xyz\n*** End Patch\n","name":"apply_patch","status":"completed","type":"custom_tool_call"},"output_index":1,"sequence_number":32,"type":"response.output_item.done"}

event: response.completed
data: {"response":{"id":"resp_trimmed","object":"response","status":"completed","model":"mai-code-2-flash","output":[{"content":[],"encrypted_content":"oc03Q4aVPlttvs+3Thm8HlwM...","id":"iZFlsMcWj9iyMeuIDSF7I4vR...","summary":[],"type":"reasoning"},{"call_id":"call_Gs49jwGhxePUEOI2aHbDPWDc","id":"8nY0RpmJT6N4v9REbCY5y8Sl...","input":"*** Begin Patch\n*** Update File: app.yaml\n@@\n-db:\n-  password: hunter2xyz\n+db:\n+  pass: hunter2xyz\n*** End Patch\n","name":"apply_patch","status":"completed","type":"custom_tool_call"}],"usage":{"input_tokens":17221,"input_tokens_details":{"cache_write_tokens":0,"cached_tokens":16896},"output_tokens":61,"output_tokens_details":{"reasoning_tokens":10},"total_tokens":17282}},"sequence_number":33,"type":"response.completed"}

'''


class FixtureTest(TempDirCase):
    def test_apply_patch_fixture_end_to_end(self):
        original = APPLY_PATCH_SSE.encode()
        n = original.count(b"hunter2xyz")
        self.assertEqual(n, 7)
        masked = original.replace(b"hunter2xyz", b"<SECRET_1>")
        # The model would have split the placeholder too: ": hunter" + "2xyz" becomes ": <SEC" + "RET_1>".
        self.assertIn(b'"delta":": hunter"', masked)
        masked = masked.replace(b'"delta":": hunter"', b'"delta":": <SEC"').replace(b'"delta":"2xyz"',
                                                                                 b'"delta":"RET_1>"')
        v = self.vault()
        v.add_values(["hunter2xyz"])
        r = StreamRestorer(v)
        p = SSEParser()
        out, last = b"", None
        for k in range(0, len(masked), 7):
            for e in p.feed(masked[k:k + 7]):
                out += restore_sse_event(r, e)
                last = e.name or last
        for e in p.close():
            out += restore_sse_event(r, e)
        out += restore_sse_close(r, last)
        self.assertNotIn(b"<SECRET_", out)
        self.assertEqual(out.count(b"hunter2xyz"), n + 1)  # + the re-joined ": hunter" / "2xyz" pair

        want, got = SSEParser().feed(original), SSEParser().feed(out)
        self.assertEqual([e.name for e in got], [e.name for e in want])
        joined = {}
        for w, g in zip(want, got):
            wo, go = w.json(), g.json()
            if w.name == "response.custom_tool_call_input.delta":
                self.assertEqual({k: x for k, x in go.items() if k != "delta"},
                                 {k: x for k, x in wo.items() if k != "delta"})
                joined.setdefault("want", []).append(wo["delta"])
                joined.setdefault("got", []).append(go["delta"])
            else:
                self.assertEqual(go, wo, w.name)
        self.assertEqual("".join(joined["got"]), "".join(joined["want"]))
        done = next(e.json() for e in got if e.name == "response.custom_tool_call_input.done")
        self.assertEqual("".join(joined["got"]), done["input"])
        self.assertIn("-  password: hunter2xyz\n+db:\n+  pass: hunter2xyz\n", done["input"])
        # events without a placeholder went out byte for byte
        self.assertIn(want[0].raw, out)


if __name__ == "__main__":
    unittest.main()
