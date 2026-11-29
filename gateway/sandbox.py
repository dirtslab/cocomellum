"""Run the downstream agent inside a bubblewrap sandbox (see notes/air-integration-checklist.md).

Why: the gateway's path guard relies on the agent asking before it touches a path outside its folder, and
Copilot doesn't ask for relative paths (`cat ../../maps/*.json` read the real values). Inside the sandbox
those files simply don't exist. The agent sees:

    /usr, /etc (+ /bin, /lib, ... links)   read-only system
    the agent's binary directory           read-only (only the binary itself when that directory is $HOME,
                                           holds $HOME or the cache, e.g. a binary right in ~ or /)
    $MPG_CACHE/shadow                      read-write: the sanitized shadow copies, nothing else of the cache
    $MPG_CACHE/agent                       read-write: the agent's own home/cache (COPILOT_HOME, ...)
    $HOME, /tmp, /run                      empty tmpfs (so ~/.copilot transcripts, keyrings, real repos,
                                           mapping files and traffic logs are all invisible)

The network stays on: the agent needs its model API. MPG_SANDBOX=0 turns the sandbox off (fail closed:
without bwrap the gateway refuses to start unless you do). MPG_SANDBOX_RO / MPG_SANDBOX_RW add
colon-separated paths for other agents.

Copilot specifics: its login normally sits in the desktop keyring (D-Bus), which must not be reachable from
the sandbox. So the token goes in through COPILOT_GITHUB_TOKEN (from the environment, else `gh auth token`),
and `--secret-env-vars` makes Copilot strip it from every shell it runs.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

TOKEN_VARS = ("COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN")


class SandboxError(RuntimeError):
    pass


def enabled() -> bool:
    return os.environ.get("MPG_SANDBOX", "1") != "0"


def _resolve(cmd0: str) -> Path:
    found = shutil.which(cmd0)
    if not found:
        raise SandboxError(f"downstream command not found: {cmd0}")
    return Path(found).resolve()


def _is_copilot(binary: Path) -> bool:
    return binary.name in ("copilot", "copilot-acp")


def _copilot_token(env: dict) -> str | None:
    for v in TOKEN_VARS:
        if env.get(v):
            return env[v]
    try:
        out = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=10)
        return out.stdout.strip() or None
    except (OSError, subprocess.TimeoutExpired):
        return None


def _ro_view(binary: Path, home: Path, cache: Path) -> Path:
    """What to bind read-only for the agent's binary: its directory, so files next to it work, unless that
    directory is or holds $HOME or the cache (binding it would undo the empty $HOME or show the mapping
    files); then only the binary itself."""
    d = binary.parent
    if home.resolve().is_relative_to(d) or cache.resolve().is_relative_to(d):
        return binary
    return d


def wrap(downstream: list[str], cache: Path, env: dict) -> tuple[list[str], dict, list[str]]:
    """Return (argv, env, notes) to start the downstream agent sandboxed. env is modified copy."""
    bwrap = shutil.which("bwrap")
    if not bwrap:
        raise SandboxError("bubblewrap (bwrap) is not installed; install it, or set MPG_SANDBOX=0 to run the "
                           "agent unsandboxed (it can then read the mapping files via relative paths)")
    binary = _resolve(downstream[0])
    home = Path.home()
    shadows = cache / "shadow"
    agent_dir = cache / "agent"
    for d in (shadows, agent_dir / "home", agent_dir / "cache"):
        d.mkdir(parents=True, exist_ok=True, mode=0o700)

    env = dict(env)
    args = list(downstream[1:])
    notes = []
    if _is_copilot(binary):
        env["COPILOT_HOME"] = str(agent_dir / "home")
        env["COPILOT_CACHE_HOME"] = str(agent_dir / "cache")
        token = _copilot_token(env)
        if not token:
            raise SandboxError("no GitHub token for Copilot: set COPILOT_GITHUB_TOKEN (a fine-grained token with "
                               "the 'Copilot Requests' permission) in the acp.json env, or log in with `gh`")
        for v in TOKEN_VARS:
            env.pop(v, None)
        env["COPILOT_GITHUB_TOKEN"] = token
        args += ["--secret-env-vars=" + ",".join(TOKEN_VARS)]
        notes.append("copilot: own COPILOT_HOME, token via COPILOT_GITHUB_TOKEN (hidden from its shells)")

    argv = [bwrap, "--die-with-parent", "--new-session", "--unshare-all", "--share-net",
            "--ro-bind", "/usr", "/usr", "--ro-bind", "/etc", "/etc",
            "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/run",
            "--ro-bind-try", "/run/systemd/resolve", "/run/systemd/resolve"]  # DNS via systemd-resolved
    for top in ("/bin", "/sbin", "/lib", "/lib32", "/lib64"):
        if os.path.islink(top):
            argv += ["--symlink", os.readlink(top), top]
        elif os.path.isdir(top):
            argv += ["--ro-bind", top, top]
    argv += ["--tmpfs", str(home)]
    if not str(binary).startswith(("/usr/", "/bin/", "/sbin/")):
        view = str(_ro_view(binary, home, cache))
        argv += ["--ro-bind", view, view]
    for extra in filter(None, os.environ.get("MPG_SANDBOX_RO", "").split(":")):
        argv += ["--ro-bind-try", extra, extra]
    argv += ["--bind", str(shadows), str(shadows), "--bind", str(agent_dir), str(agent_dir)]
    for extra in filter(None, os.environ.get("MPG_SANDBOX_RW", "").split(":")):
        argv += ["--bind-try", extra, extra]
    argv += ["--chdir", str(shadows), "--", str(binary), *args]
    return argv, env, notes


if __name__ == "__main__":  # print the bwrap command for a downstream, e.g. `python3 sandbox.py copilot-acp --acp`
    from rules import cache_dir
    a, _, n = wrap(sys.argv[1:], cache_dir(), dict(os.environ))
    print(" ".join(a))
    print("\n".join(n))
