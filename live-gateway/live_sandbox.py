"""bubblewrap sandbox for the live gateway's agent (notes/live-gateway.md, "ACP side").

Unlike sandbox.py (shadow gateway), Copilot works on the real repo here, so $HOME stays visible. What the
sandbox takes away is everything that is not the repo but holds credentials or the gateway's own state:

    /usr, /etc (+ /bin, /lib, ... links)   read-only system
    $HOME                                  read-write, minus SENSITIVE (tmpfs over dirs, /dev/null over files)
    $MPG_CACHE                             empty tmpfs (vault, CA key, logs, old shadow maps)...
      $MPG_CACHE/live/agent                ...except the agent's own home/cache (rw, COPILOT_HOME)
      the gateway CA certificate           ...and the CA cert (ro, NODE_EXTRA_CA_CERTS)
    /tmp, /run                             empty tmpfs (keyring/D-Bus sockets under /run/user are gone)

Workspaces outside $HOME need MPG_SANDBOX_RW (colon-separated, like MPG_SANDBOX_RO). The network stays on:
the agent reaches its model only through the gateway's proxy (HTTPS_PROXY), which masks every request.
Token handling is sandbox.py's: COPILOT_GITHUB_TOKEN from the environment or `gh auth token`, stripped from
the agent's shells with --secret-env-vars, because the desktop keyring is not reachable from in here.
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "gateway"))  # sandbox.py
from sandbox import TOKEN_VARS, SandboxError, _copilot_token, _is_copilot, _resolve

# Relative to $HOME. Hidden only if they exist (bwrap needs an existing mount point to cover).
SENSITIVE = (".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker", ".config/gh", ".config/github-copilot",
             ".copilot", ".local/share/keyrings", ".password-store", ".netrc", ".git-credentials", ".pki",
             ".mozilla", ".config/google-chrome", ".config/chromium", ".jetbrains",
             # the default gateway cache, in case MPG_CACHE points elsewhere (shadow maps, traffic logs)
             ".cache/mpg")


def _hide(path: Path, home: Path) -> list[str]:
    """bwrap args that make an existing path look empty. A symlink is covered at its target, and only when
    that target is inside $HOME (anything outside is not mounted in the first place)."""
    if not os.path.lexists(path):
        return []
    if path.is_symlink():
        target = Path(os.path.realpath(path))
        if not target.exists() or not target.is_relative_to(Path(os.path.realpath(home))):
            return []
        path = target
    if path.is_dir():
        return ["--tmpfs", str(path)]
    return ["--ro-bind", "/dev/null", str(path)]


def agent_can_write(path) -> bool:
    """Whether the sandboxed agent sees path read-write: it is under $HOME or an MPG_SANDBOX_RW entry."""
    real = Path(os.path.realpath(path))
    roots = [Path.home(), *filter(None, os.environ.get("MPG_SANDBOX_RW", "").split(":"))]
    return any(real.is_relative_to(os.path.realpath(r)) for r in roots)


def wrap(downstream: list[str], env: dict, cache: Path, ca_cert: Path,
         hide=()) -> tuple[list[str], dict, list[str]]:
    """Return (argv, env, notes) to start the downstream agent sandboxed; env is a modified copy.
    ca_cert: the file the agent's NODE_EXTRA_CA_CERTS names (ca.pem, or bundle.pem with the user's own
    extra CA), bound read-only. hide: extra paths to cover (the traffic log, a custom log dir), if they exist."""
    bwrap = shutil.which("bwrap")
    if not bwrap:
        raise SandboxError("bubblewrap (bwrap) is not installed; install it, or set MPG_SANDBOX=0 to run the "
                           "agent unsandboxed (it can then read the vault, the CA key and your credentials)")
    binary = _resolve(downstream[0])
    home = Path.home()
    cache = Path(cache)
    ca_cert = Path(ca_cert)
    agent_dir = cache / "live" / "agent"
    for d in (agent_dir / "home", agent_dir / "cache"):
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not ca_cert.is_file():
        raise SandboxError(f"CA certificate {ca_cert} is missing")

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
    # Order matters: later mounts cover earlier ones. Home and the extra binds first, then the holes, so an
    # extra bind of e.g. ~/.config can't re-expose ~/.config/gh.
    argv += ["--bind", str(home), str(home)]
    if not str(binary).startswith(("/usr/", "/bin/", "/sbin/")):
        argv += ["--ro-bind", str(binary.parent), str(binary.parent)]
    for extra in filter(None, os.environ.get("MPG_SANDBOX_RO", "").split(":")):
        argv += ["--ro-bind-try", extra, extra]
    for extra in filter(None, os.environ.get("MPG_SANDBOX_RW", "").split(":")):
        argv += ["--bind-try", extra, extra]
    hidden = []
    for rel in SENSITIVE:
        a = _hide(home / rel, home)
        if a:
            argv += a
            hidden.append(rel)
    for extra in hide:  # only inside $HOME: elsewhere nothing is mounted, or it is a tmpfs anyway
        if Path(extra).is_relative_to(home):
            argv += _hide(Path(extra), home)
    # The gateway's state last, so no extra bind above can re-expose it: an empty cache with two holes.
    argv += ["--tmpfs", str(cache), "--bind", str(agent_dir), str(agent_dir),
             "--ro-bind", str(ca_cert), str(ca_cert)]
    argv += ["--chdir", str(home), "--", str(binary), *args]
    notes.append(f"home visible except: {', '.join(hidden) or '(none of the sensitive paths exist)'}")
    return argv, env, notes


if __name__ == "__main__":  # print the bwrap command, e.g. `python3 live_sandbox.py copilot-acp --acp`
    from rules import cache_dir
    cache = cache_dir()
    a, _, n = wrap(sys.argv[1:], dict(os.environ), cache, cache / "live" / "ca" / "ca.pem")
    print(" ".join(a))
    print("\n".join(n))
