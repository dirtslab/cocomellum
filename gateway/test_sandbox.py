"""The agent's bubblewrap view (sandbox.py): shadow copies and its own dir, never the mapping files or $HOME.

    cd gateway && python3 -m unittest test_sandbox -v

The last tests run the real bwrap (skipped when it is missing or can't create namespaces here).
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))

import sandbox  # noqa: E402


def pairs(argv, flag):
    """The source path of every `flag SRC DEST` in argv."""
    return [argv[i + 1] for i, a in enumerate(argv) if a == flag]


class SandboxTestCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.cache = self.home / ".cache/mpg"
        env = mock.patch.dict(os.environ, {"HOME": str(self.home)})
        env.start()
        self.addCleanup(env.stop)
        for var in ("MPG_SANDBOX", "MPG_SANDBOX_RO", "MPG_SANDBOX_RW"):
            os.environ.pop(var, None)

    def agent(self, path: Path, body="#!/bin/sh\n") -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)
        path.chmod(0o755)
        return path


class WrapTest(SandboxTestCase):
    """wrap() without running bwrap: `which bwrap` is faked, so these run where bwrap isn't installed."""

    def wrap(self, binary, env=None, cache=None):
        real_which = shutil.which
        with mock.patch.object(sandbox.shutil, "which",
                               lambda c: "/usr/bin/bwrap" if c == "bwrap" else real_which(c)):
            return sandbox.wrap([str(binary), "--acp"], cache or self.cache, env if env is not None else {})

    def test_empty_home_is_mounted_before_the_dirs_inside_it(self):
        binary = self.agent(self.home / "tools/copilot")
        argv, _, _ = self.wrap(binary, {"COPILOT_GITHUB_TOKEN": "tok"})
        tmpfs_home = next(i for i, a in enumerate(argv) if a == "--tmpfs" and argv[i + 1] == str(self.home))
        # bwrap mounts in order: a bind before the tmpfs over $HOME would be hidden by it
        for i, a in enumerate(argv):
            if a in ("--bind", "--ro-bind") and argv[i + 1].startswith(str(self.home)):
                self.assertGreater(i, tmpfs_home, argv[i + 1])
        self.assertEqual(pairs(argv, "--bind"), [str(self.cache / "shadow"), str(self.cache / "agent")])
        self.assertEqual(argv[argv.index("--chdir") + 1], str(self.cache / "shadow"))

    def test_binary_directory_is_bound_read_only(self):
        binary = self.agent(self.home / "tools/copilot")
        argv, _, _ = self.wrap(binary, {"COPILOT_GITHUB_TOKEN": "tok"})
        self.assertIn(str(binary.parent), pairs(argv, "--ro-bind"))

    def test_binary_right_in_home_binds_only_the_binary(self):
        binary = self.agent(self.home / "copilot")
        argv, _, _ = self.wrap(binary, {"COPILOT_GITHUB_TOKEN": "tok"})
        self.assertIn(str(binary), pairs(argv, "--ro-bind"))
        self.assertNotIn(str(self.home), pairs(argv, "--ro-bind"))

    def test_binary_next_to_the_cache_binds_only_the_binary(self):
        cache = self.tmp / "state/cache"
        binary = self.agent(self.tmp / "state/agent")
        argv, _, _ = self.wrap(binary, {}, cache=cache)
        self.assertIn(str(binary), pairs(argv, "--ro-bind"))
        self.assertNotIn(str(binary.parent), pairs(argv, "--ro-bind"))

    def test_ro_view_never_binds_root_or_an_ancestor_of_home(self):
        self.assertEqual(sandbox._ro_view(Path("/agent"), self.home, self.cache), Path("/agent"))
        self.assertEqual(sandbox._ro_view(self.tmp / "agent", self.home, self.cache), self.tmp / "agent")
        self.assertEqual(sandbox._ro_view(Path("/opt/x/agent"), self.home, self.cache), Path("/opt/x"))

    def test_extra_paths_from_the_environment(self):
        binary = self.agent(self.tmp / "opt/agent")
        os.environ["MPG_SANDBOX_RO"] = "/opt/ro1::/opt/ro2"
        os.environ["MPG_SANDBOX_RW"] = "/opt/rw"
        argv, _, _ = self.wrap(binary)
        self.assertEqual(pairs(argv, "--ro-bind-try")[-2:], ["/opt/ro1", "/opt/ro2"])
        self.assertEqual(pairs(argv, "--bind-try"), ["/opt/rw"])

    def test_other_agent_gets_no_copilot_handling(self):
        binary = self.agent(self.tmp / "opt/agent")
        with mock.patch.object(sandbox.subprocess, "run", side_effect=AssertionError("gh must not run")):
            argv, env, notes = self.wrap(binary, {"GH_TOKEN": "tok"})
        self.assertEqual(env, {"GH_TOKEN": "tok"})
        self.assertEqual(argv[argv.index("--") + 1:], [str(binary), "--acp"])
        self.assertEqual(notes, [])

    def test_copilot_without_a_token_is_refused(self):
        binary = self.agent(self.tmp / "opt/copilot")
        no_gh = subprocess.CompletedProcess(["gh"], 1, stdout="", stderr="")
        with mock.patch.object(sandbox.subprocess, "run", return_value=no_gh):
            with self.assertRaises(sandbox.SandboxError):
                self.wrap(binary, {})

    def test_enabled_unless_turned_off(self):
        self.assertTrue(sandbox.enabled())
        os.environ["MPG_SANDBOX"] = "1"
        self.assertTrue(sandbox.enabled())
        os.environ["MPG_SANDBOX"] = "0"
        self.assertFalse(sandbox.enabled())


def _bwrap_works() -> bool:
    if not shutil.which("bwrap"):
        return False
    try:
        r = subprocess.run(["bwrap", "--unshare-all", "--ro-bind", "/", "/", "true"], capture_output=True,
                           timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


@unittest.skipUnless(_bwrap_works(), "bwrap is missing or can't create namespaces here")
class RealBwrapTest(SandboxTestCase):
    """What the agent can see inside the real sandbox. The agent is a shell script that exits 0 only when the
    mapping file is invisible and the shadow dir is there."""

    def run_agent(self, binary: Path, cache: Path) -> subprocess.CompletedProcess:
        argv, env, _ = sandbox.wrap([str(binary)], cache, {"PATH": "/usr/bin:/bin"})
        return subprocess.run(argv, env=env, capture_output=True, text=True, timeout=30)

    def check(self, binary_path: Path, cache: Path):
        maps = cache / "maps"
        maps.mkdir(parents=True)
        (maps / "proj.json").write_text('{"<SECRET_1>": "real value"}')
        binary = self.agent(binary_path, f"#!/bin/sh\ntest ! -e {maps}/proj.json && test -d {cache}/shadow "
                                         f"&& test ! -e ../maps\n")
        r = self.run_agent(binary, cache)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_mapping_files_are_invisible(self):
        self.check(self.tmp / "opt/agent", self.cache)

    def test_mapping_files_are_invisible_with_the_binary_next_to_the_cache(self):
        self.check(self.tmp / "state/agent", self.tmp / "state/cache")

    def test_mapping_files_are_invisible_with_the_binary_in_home(self):
        self.check(self.home / "agent", self.cache)


if __name__ == "__main__":
    unittest.main()
