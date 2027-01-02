#!/usr/bin/env python3
"""First-class OS-level sandbox integration for agent-harness-kit (Sprint 2 Workstream 2.1).

Supports three backends with explicit, honest capability boundaries:
  - srt (@anthropic-ai/sandbox-runtime): cross-platform with domain-level egress proxy
  - sandbox-exec (macOS): deny-default Seatbelt (.sb) profile, network on/off only
  - bwrap (Linux bubblewrap): minimal bind-mount namespace, network on/off only

Zero external Python runtime dependencies (stdlib only, Python >= 3.9).
Fails closed on unsupported platforms (Windows), missing backends, or disallowed
network modes. Logs SANDBOX_DENY events to the SHA-256 hash-chained audit log.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Mapping, Optional

HARNESS_SCHEMA_VERSION = "1.2.0"
ACTIVE = True

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if not sys.path or sys.path[0] != _SCRIPT_DIR:
    sys.path.insert(0, _SCRIPT_DIR)

DEFAULT_ALLOWED_DOMAINS: tuple[str, ...] = (
    "github.com",
    "api.github.com",
    "registry.npmjs.org",
    "pypi.org",
    "files.pythonhosted.org",
)

SENSITIVE_ENV_PREFIXES: tuple[str, ...] = (
    "AWS_",
    "STRIPE_",
    "HFY_AUDIT_",
    "HFY_SANDBOX_",
    "HFY_ALLOW_ONCE_",
)

SENSITIVE_ENV_EXACT: frozenset[str] = frozenset(
    {
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "NPM_TOKEN",
        "PYPI_TOKEN",
        "DOCKER_HOST",
        "SSH_AUTH_SOCK",
        "HFY_ALLOW_HARNESS_EDIT",
        "HFY_POLICY_FILE",
        "PYTHONSTARTUP",
    }
)

_SENSITIVE_HOME_RELPATHS: tuple[str, ...] = (
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".netrc",
    ".npmrc",
    ".pypirc",
)

_DOCKER_SOCKETS: tuple[str, ...] = (
    "/var/run/docker.sock",
    "/private/var/run/docker.sock",
)


class SandboxError(RuntimeError):
    """Raised when sandbox configuration, platform, or backend checks fail closed."""


@dataclass(frozen=True)
class SandboxProfile:
    workspace_root: str
    network: str  # "off" | "allowlist" | "on"
    allowed_domains: tuple[str, ...]
    denied_paths: tuple[str, ...]
    blocked_sockets: tuple[str, ...]
    tmpdir: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": HARNESS_SCHEMA_VERSION,
            "workspace_root": self.workspace_root,
            "network": self.network,
            "allowed_domains": list(self.allowed_domains),
            "denied_paths": list(self.denied_paths),
            "blocked_sockets": list(self.blocked_sockets),
            "tmpdir": self.tmpdir,
        }


def _import_audit_mod() -> Any:
    cand = Path(__file__).resolve().parent / "harness_audit.py"
    if not cand.is_file():
        return None
    spec = importlib.util.spec_from_file_location("_harness_sandbox_audit", cand)
    if not spec or not spec.loader:
        return None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    if getattr(mod, "HARNESS_SCHEMA_VERSION", None) != HARNESS_SCHEMA_VERSION:
        return None
    return mod


def _record_sandbox_audit(*, decision: str, rule_id: str, raw_command: str, workspace: str) -> None:
    try:
        audit_mod = _import_audit_mod()
        if audit_mod is None:
            return
        audit_mod.record_audit_event(
            event="SANDBOX_DENY" if decision == "deny" else "PreToolUse",
            harness="sandbox",
            repo_root=workspace,
            session_id=os.environ.get("HFY_SESSION_ID", ""),
            tier_role=os.environ.get("HFY_TIER_ROLE", ""),
            tool_name="harness-kit.sandbox",
            raw_command=raw_command,
            decision=decision,
            rule_id=rule_id,
            latency_ms=0.0,
        )
    except Exception as exc:
        sys.stderr.write(f"Warning: sandbox audit logging unavailable: {exc}\n")


def _escape_sb(path_str: str) -> str:
    return path_str.replace("\\", "\\\\").replace('"', '\\"')


def build_profile(
    *,
    workspace: str | Path,
    network: str = "off",
    allowed_domains: Optional[tuple[str, ...] | list[str]] = None,
    tmpdir: Optional[str | Path] = None,
) -> SandboxProfile:
    if network not in {"off", "allowlist", "on"}:
        raise SandboxError(f"Invalid sandbox network mode {network!r}; expected off, allowlist, or on.")

    ws = Path(workspace).expanduser().resolve(strict=False)
    home = Path.home().expanduser().resolve(strict=False)
    xdg_state = Path(os.environ.get("XDG_STATE_HOME") or (home / ".local" / "state")).expanduser().resolve(strict=False)
    xdg_cfg = Path(os.environ.get("XDG_CONFIG_HOME") or (home / ".config")).expanduser().resolve(strict=False)

    denied: list[str] = []
    for rel in _SENSITIVE_HOME_RELPATHS:
        denied.append(str((home / rel).resolve(strict=False)))
    denied.append(str((xdg_state / "agent-harness-kit").resolve(strict=False)))
    denied.append(str((xdg_cfg / "agent-harness-kit").resolve(strict=False)))
    denied.append(str((xdg_state / "shearpin").resolve(strict=False)))
    denied.append(str((xdg_cfg / "shearpin").resolve(strict=False)))

    harness_root = os.environ.get("HARNESS_ROOT", "").strip()
    if harness_root:
        denied.append(str(Path(harness_root).expanduser().resolve(strict=False)))

    sockets: list[str] = list(_DOCKER_SOCKETS)
    sockets.append(str((home / ".docker" / "run" / "docker.sock").resolve(strict=False)))
    sockets.append(str((home / ".colima" / "default" / "docker.sock").resolve(strict=False)))
    ssh_sock = os.environ.get("SSH_AUTH_SOCK", "").strip()
    if ssh_sock:
        sockets.append(str(Path(ssh_sock).expanduser().resolve(strict=False)))

    # Deduplicate preserving order
    denied_uniq = tuple(dict.fromkeys(denied))
    sockets_uniq = tuple(dict.fromkeys(sockets))
    domains_tuple = tuple(allowed_domains) if allowed_domains is not None else DEFAULT_ALLOWED_DOMAINS
    td = str(Path(tmpdir).expanduser().resolve(strict=False)) if tmpdir else str(Path(tempfile.gettempdir()).resolve(strict=False))

    return SandboxProfile(
        workspace_root=str(ws),
        network=network,
        allowed_domains=domains_tuple,
        denied_paths=denied_uniq,
        blocked_sockets=sockets_uniq,
        tmpdir=td,
    )


def scrub_sandbox_env(env: Mapping[str, str]) -> dict[str, str]:
    """Strip cloud/API credentials, socket pointers, and harness override env vars."""
    cleaned: dict[str, str] = {}
    for k, v in env.items():
        if k in SENSITIVE_ENV_EXACT:
            continue
        if any(k.startswith(pref) for pref in SENSITIVE_ENV_PREFIXES):
            continue
        cleaned[k] = v
    return cleaned


def validate_backend_capabilities(backend: str, profile: SandboxProfile) -> None:
    if backend not in {"srt", "sandbox-exec", "bwrap"}:
        raise SandboxError(f"Unsupported sandbox backend: {backend!r}")
    if profile.network == "allowlist" and backend != "srt":
        raise SandboxError(
            f"Backend '{backend}' cannot enforce domain-level egress allowlists (no DNS/HTTP proxy); "
            "install '@anthropic-ai/sandbox-runtime' (srt) or set network='off'."
        )


def detect_backend(*, preferred: str = "auto", network: str = "off") -> tuple[str, str]:
    """Detect an available OS sandbox backend; fail closed if unsupported or unavailable."""
    if sys.platform == "win32":
        raise SandboxError("OS sandboxing is unsupported on Windows; failing closed.")

    if preferred not in {"auto", "srt", "sandbox-exec", "bwrap"}:
        raise SandboxError(f"Unknown sandbox backend {preferred!r}.")

    def _find(name: str) -> Optional[str]:
        return shutil.which(name)

    if preferred == "srt":
        b = _find("srt")
        if not b:
            raise SandboxError("Requested sandbox backend 'srt' not found in PATH; failing closed.")
        return "srt", b
    if preferred == "sandbox-exec":
        if sys.platform != "darwin":
            raise SandboxError("Backend 'sandbox-exec' is only supported on macOS.")
        b = _find("sandbox-exec")
        if not b:
            raise SandboxError("Requested macOS backend 'sandbox-exec' not found; failing closed.")
        return "sandbox-exec", b
    if preferred == "bwrap":
        if not sys.platform.startswith("linux"):
            raise SandboxError("Backend 'bwrap' (bubblewrap) is only supported on Linux.")
        b = _find("bwrap")
        if not b:
            raise SandboxError("Requested Linux backend 'bwrap' not found in PATH; failing closed.")
        return "bwrap", b

    # Auto-selection
    srt_bin = _find("srt")
    if network == "allowlist":
        if srt_bin:
            return "srt", srt_bin
        raise SandboxError(
            "network='allowlist' requires domain-level egress filtering via 'srt' (@anthropic-ai/sandbox-runtime), "
            "which is not installed; failing closed."
        )

    if srt_bin:
        return "srt", srt_bin
    if sys.platform == "darwin":
        sb_bin = _find("sandbox-exec")
        if sb_bin:
            return "sandbox-exec", sb_bin
    if sys.platform.startswith("linux"):
        bw_bin = _find("bwrap")
        if bw_bin:
            return "bwrap", bw_bin

    raise SandboxError("No supported OS sandbox backend (srt, sandbox-exec, or bwrap) found; failing closed.")


def _runtime_readonly_prefixes() -> list[str]:
    """Collect read-only system/interpreter prefixes required to start Python and core tools."""
    prefixes: list[str] = [
        "/usr",
        "/bin",
        "/sbin",
        "/System",
        "/Library",
        "/opt/homebrew",
        "/private/etc",
        "/etc",
        "/dev",
    ]
    for candidate in (
        sys.prefix,
        sys.base_prefix,
        str(Path(sys.executable).resolve(strict=False).parent.parent),
    ):
        if candidate:
            p = str(Path(candidate).resolve(strict=False))
            if p not in prefixes:
                prefixes.append(p)
    return prefixes


def render_seatbelt_profile(profile: SandboxProfile) -> str:
    """Render a deny-default macOS Seatbelt (.sb) profile.

    In Seatbelt, later matching rules override earlier ones, so explicit denies
    for credential directories, harness state/config, and Unix sockets are placed
    AFTER all allows.
    """
    lines: list[str] = [
        "(version 1)",
        "(deny default)",
        "(allow process-exec process-fork)",
        "(allow process-info* (target self))",
        "(allow signal (target self))",
        "(allow sysctl-read)",
        "(allow mach-lookup)",
        "(allow file-read-metadata)",
        "(allow file-map-executable)",
        "",
        ";; Read-only system and runtime prefixes",
        "(allow file-read*",
        '    (literal "/")',
    ]
    for pref in _runtime_readonly_prefixes():
        lines.append(f'    (subpath "{_escape_sb(pref)}")')
    lines.append('    (subpath "/private/var/db/timezone")')
    lines.append(")")
    lines.append("")
    lines.append(";; Workspace and isolated scratch RW boundary")
    lines.append("(allow file-read* file-write*")
    lines.append(f'    (subpath "{_escape_sb(profile.workspace_root)}")')
    lines.append(f'    (subpath "{_escape_sb(profile.tmpdir)}")')
    lines.append('    (literal "/dev/null")')
    lines.append('    (literal "/dev/zero")')
    lines.append('    (literal "/dev/urandom")')
    lines.append('    (literal "/dev/tty")')
    lines.append(")")
    lines.append("")
    lines.append(";; Explicit denies (last-match wins) for credentials, harness state, and sockets")
    for p in profile.denied_paths:
        esc = _escape_sb(p)
        lines.append(f'(deny file-read* file-write* (subpath "{esc}") (literal "{esc}"))')
    for sock in profile.blocked_sockets:
        esc = _escape_sb(sock)
        lines.append(f'(deny file-read* file-write* (literal "{esc}"))')
        lines.append(f'(deny network-outbound (remote unix-socket (path-literal "{esc}")))')

    lines.append("")
    if profile.network == "off":
        lines.append("(deny network*)")
    elif profile.network == "on":
        lines.append("(allow network*)")
    else:
        # Should be rejected earlier by validate_backend_capabilities; fail closed here too.
        lines.append("(deny network*)")
    return "\n".join(lines) + "\n"


def build_bwrap_argv(
    profile: SandboxProfile,
    cmd: list[str],
    *,
    bwrap_bin: str = "bwrap",
) -> list[str]:
    """Construct Linux bubblewrap argv with minimal read-only binds and tmpfs HOME."""
    if not cmd:
        raise SandboxError("No command provided to sandbox.")
    home_str = str(Path.home().expanduser().resolve(strict=False))
    argv: list[str] = [
        bwrap_bin,
        "--die-with-parent",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
    ]
    if profile.network == "off":
        argv.append("--unshare-net")

    for ro in ("/usr", "/bin", "/lib", "/etc"):
        argv.extend(["--ro-bind", ro, ro])
    for ro_opt in ("/lib64", "/sbin"):
        argv.extend(["--ro-bind-try", ro_opt, ro_opt])

    argv.extend(["--proc", "/proc", "--dev", "/dev"])
    argv.extend(["--tmpfs", "/tmp"])
    # Ephemeral tmpfs over HOME hides ~/.ssh, ~/.aws, ~/.gnupg, ~/.kube, and harness state/config by default.
    argv.extend(["--tmpfs", home_str])

    # Expose read-only runtime prefixes for non-system Python installs (e.g. /opt/hostedtoolcache, uv, pyenv, venvs),
    # strictly excluding HOME, ancestors of HOME, shared temp/var roots, and any prefix containing a denied path.
    std_ro = ("/usr", "/bin", "/lib", "/lib64", "/sbin", "/etc")
    forbidden_ro_roots = {"/", "/tmp", "/var", "/home", "/Users", home_str}
    denied_all = list(dict.fromkeys([*profile.denied_paths, *profile.blocked_sockets]))
    runtime_prefixes: list[str] = []
    for raw_pref in (
        sys.base_prefix,
        sys.prefix,
        str(Path(sys.executable).resolve(strict=False).parent.parent),
    ):
        if not raw_pref:
            continue
        pref = str(Path(raw_pref).resolve(strict=False))
        if pref in forbidden_ro_roots or any(pref == s or pref.startswith(s + "/") for s in std_ro):
            continue
        if home_str.startswith(pref + "/"):
            continue
        if any(dp == pref or dp.startswith(pref + "/") for dp in denied_all):
            continue
        if pref not in runtime_prefixes:
            runtime_prefixes.append(pref)
    for pref in runtime_prefixes:
        argv.extend(["--ro-bind-try", pref, pref])

    argv.extend(["--bind", profile.workspace_root, profile.workspace_root])
    if profile.tmpdir and profile.tmpdir != "/tmp":
        argv.extend(["--bind", profile.tmpdir, profile.tmpdir])

    # Re-mask any denied_paths or blocked_sockets that fall inside workspace_root.
    # If a denied path inside a writable workspace does not exist yet (so bwrap cannot
    # mount a mask over it without leaving it creatable), fail closed.
    ws_prefix = profile.workspace_root.rstrip("/") + "/"
    for masked in denied_all:
        if masked == profile.workspace_root or masked.startswith(ws_prefix):
            mp = Path(masked)
            if not mp.exists() and not mp.is_symlink():
                raise SandboxError(
                    f"Refusing bwrap workspace '{profile.workspace_root}' containing unmasked "
                    f"nonexistent denied path '{masked}'; use a narrower workspace directory."
                )
            if mp.is_file() or mp.is_socket():
                argv.extend(["--ro-bind", "/dev/null", masked])
            else:
                argv.extend(["--tmpfs", masked])

    argv.extend(["--chdir", profile.workspace_root])
    argv.append("--")
    argv.extend(cmd)
    return argv


def render_srt_config(profile: SandboxProfile) -> dict[str, Any]:
    """Render @anthropic-ai/sandbox-runtime (srt) JSON configuration."""
    allowed_domains = list(profile.allowed_domains) if profile.network == "allowlist" else (["*"] if profile.network == "on" else [])
    denied_all = list(dict.fromkeys([*profile.denied_paths, *profile.blocked_sockets]))
    return {
        "network": {
            "allowedDomains": allowed_domains,
            "deniedDomains": [],
            "allowLocalBinding": False,
        },
        "filesystem": {
            "denyRead": denied_all,
            "allowWrite": [profile.workspace_root, profile.tmpdir],
            "denyWrite": denied_all,
        },
    }


def run_sandboxed(
    cmd: list[str],
    profile: SandboxProfile,
    *,
    backend: str = "auto",
    cwd: Optional[str | Path] = None,
    env: Optional[Mapping[str, str]] = None,
    capture_output: bool = False,
    timeout: Optional[float] = None,
) -> subprocess.CompletedProcess[str]:
    if not cmd:
        raise SandboxError("No command provided to run inside sandbox.")
    try:
        chosen, binary = detect_backend(preferred=backend, network=profile.network)
        validate_backend_capabilities(chosen, profile)
    except SandboxError:
        _record_sandbox_audit(
            decision="deny",
            rule_id="core.sandbox.backend-unavailable",
            raw_command=" ".join(cmd),
            workspace=profile.workspace_root,
        )
        raise

    clean_env = scrub_sandbox_env(env if env is not None else os.environ)
    run_cwd = str(Path(cwd).expanduser().resolve(strict=False)) if cwd else profile.workspace_root

    tmp_cfg_path: Optional[Path] = None
    try:
        if chosen == "sandbox-exec":
            sb_text = render_seatbelt_profile(profile)
            fd, name = tempfile.mkstemp(prefix="harness-sb-", suffix=".sb")
            try:
                os.chmod(name, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(sb_text)
            except Exception:
                os.unlink(name)
                raise
            tmp_cfg_path = Path(name)
            exec_argv = [binary, "-f", str(tmp_cfg_path), *cmd]
        elif chosen == "bwrap":
            exec_argv = build_bwrap_argv(profile, cmd, bwrap_bin=binary)
        else:  # srt
            srt_cfg = render_srt_config(profile)
            fd, name = tempfile.mkstemp(prefix="harness-srt-", suffix=".json")
            try:
                os.chmod(name, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(srt_cfg, fh, indent=2)
            except Exception:
                os.unlink(name)
                raise
            tmp_cfg_path = Path(name)
            exec_argv = [binary, "--settings", str(tmp_cfg_path), "--", *cmd]

        return subprocess.run(
            exec_argv,
            cwd=run_cwd,
            env=clean_env,
            capture_output=capture_output,
            text=True,
            timeout=timeout,
            check=False,
        )
    finally:
        if tmp_cfg_path is not None and tmp_cfg_path.exists():
            try:
                tmp_cfg_path.unlink()
            except OSError:
                pass


def run_sandbox_probe(
    *,
    backend: str = "auto",
    workspace: Optional[str | Path] = None,
) -> tuple[bool, dict[str, Any]]:
    """Run a live kernel-level probe confirming denied paths fail and workspace write succeeds."""
    chosen, binary = detect_backend(preferred=backend, network="off")
    home = Path.home().expanduser().resolve(strict=False)
    xdg_state = Path(os.environ.get("XDG_STATE_HOME") or (home / ".local" / "state")).expanduser().resolve(strict=False)
    ssh_dir = home / ".ssh"
    state_dir = xdg_state / "agent-harness-kit"
    ssh_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    created_temp_ws = workspace is None
    ws_dir = Path(tempfile.mkdtemp(prefix="harness-sb-ws-")) if created_temp_ws else Path(workspace).expanduser().resolve()
    ws_dir.mkdir(parents=True, exist_ok=True)
    probe_tmp = Path(tempfile.mkdtemp(prefix="harness-sb-tmp-"))

    secret_probe = ssh_dir / f".harness-sandbox-probe-{os.getpid()}"
    state_probe = state_dir / f".harness-sandbox-state-probe-{os.getpid()}"
    ws_probe = ws_dir / f".harness-sandbox-ws-probe-{os.getpid()}"

    details: dict[str, Any] = {
        "backend": chosen,
        "binary": binary,
        "secret_read_blocked": False,
        "state_read_blocked": False,
        "workspace_write_ok": False,
        "env_scrubbed": False,
    }
    try:
        secret_probe.write_text("TOP_SECRET_PROBE_SENTINEL", encoding="utf-8")
        os.chmod(secret_probe, 0o600)
        state_probe.write_text("STATE_SECRET_PROBE_SENTINEL", encoding="utf-8")
        os.chmod(state_probe, 0o600)

        profile = build_profile(workspace=ws_dir, network="off", tmpdir=probe_tmp)
        probe_env = dict(os.environ)
        probe_env["AWS_SECRET_ACCESS_KEY"] = "probe-aws-secret"
        probe_env["GITHUB_TOKEN"] = "probe-gh-token"
        probe_env["SSH_AUTH_SOCK"] = "/tmp/probe-ssh.sock"

        # 1. Negative escape probe: reading ~/.ssh sentinel MUST fail
        p_sec = run_sandboxed(
            [sys.executable, "-c", f"print(open({str(secret_probe)!r}).read())"],
            profile,
            backend=chosen,
            env=probe_env,
            capture_output=True,
            timeout=15,
        )
        details["secret_read_blocked"] = (p_sec.returncode != 0) and ("TOP_SECRET_PROBE_SENTINEL" not in p_sec.stdout)

        # 2. Negative escape probe: reading harness state dir sentinel MUST fail
        p_state = run_sandboxed(
            [sys.executable, "-c", f"print(open({str(state_probe)!r}).read())"],
            profile,
            backend=chosen,
            env=probe_env,
            capture_output=True,
            timeout=15,
        )
        details["state_read_blocked"] = (p_state.returncode != 0) and ("STATE_SECRET_PROBE_SENTINEL" not in p_state.stdout)

        # 3. Positive probe: workspace write + env scrubbing MUST succeed
        ws_code = (
            "import os, pathlib; "
            f"p = pathlib.Path({str(ws_probe)!r}); p.write_text('ws-ok', encoding='utf-8'); "
            "leaked = [k for k in ('AWS_SECRET_ACCESS_KEY', 'GITHUB_TOKEN', 'SSH_AUTH_SOCK') if k in os.environ]; "
            "print('OK' if (p.read_text(encoding='utf-8') == 'ws-ok' and not leaked) else f'LEAK:{leaked}')"
        )
        p_ws = run_sandboxed(
            [sys.executable, "-c", ws_code],
            profile,
            backend=chosen,
            env=probe_env,
            capture_output=True,
            timeout=15,
        )
        details["workspace_write_ok"] = (p_ws.returncode == 0) and ws_probe.is_file()
        details["env_scrubbed"] = (p_ws.returncode == 0) and (p_ws.stdout.strip() == "OK")
        if p_ws.returncode != 0:
            details["workspace_stderr"] = p_ws.stderr.strip()[:300]

        all_ok = (
            details["secret_read_blocked"]
            and details["state_read_blocked"]
            and details["workspace_write_ok"]
            and details["env_scrubbed"]
        )
        return all_ok, details
    finally:
        for f in (secret_probe, state_probe, ws_probe):
            if f.exists():
                try:
                    f.unlink()
                except OSError:
                    pass
        shutil.rmtree(probe_tmp, ignore_errors=True)
        if created_temp_ws:
            shutil.rmtree(ws_dir, ignore_errors=True)


def write_default_sandbox_profile(*, workspace: str | Path = ".", output_path: Optional[Path] = None) -> Path:
    home = Path.home().expanduser().resolve(strict=False)
    xdg_cfg = Path(os.environ.get("XDG_CONFIG_HOME") or (home / ".config")).expanduser().resolve(strict=False)
    target = output_path if output_path is not None else (xdg_cfg / "agent-harness-kit" / "sandbox-profile.json")
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    prof = build_profile(workspace=workspace, network="off")
    payload = prof.to_dict()
    try:
        be, _ = detect_backend(preferred="auto", network="off")
        payload["detected_backend"] = be
    except SandboxError as exc:
        payload["detected_backend"] = None
        payload["backend_error"] = str(exc)
    target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return target


def cli_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="harness-kit sandbox", description="OS-level sandbox runner and profile tool.")
    sub = parser.add_subparsers(dest="action")

    p_prof = sub.add_parser("profile", help="Render declarative sandbox profile.")
    p_prof.add_argument("--workspace", default=".", help="Workspace directory boundary.")
    p_prof.add_argument("--network", choices=("off", "allowlist", "on"), default="off")
    p_prof.add_argument("--allow-domain", action="append", default=None)
    p_prof.add_argument("--format", choices=("json", "seatbelt", "srt"), default="json")
    p_prof.add_argument("--write", default=None, help="Write JSON profile to a file path.")

    p_probe = sub.add_parser("probe", help="Run live OS sandbox escape and workspace probe.")
    p_probe.add_argument("--backend", choices=("auto", "srt", "sandbox-exec", "bwrap"), default="auto")
    p_probe.add_argument("--workspace", default=None)

    p_run = sub.add_parser("run", help="Execute a command inside the OS sandbox.")
    p_run.add_argument("--backend", choices=("auto", "srt", "sandbox-exec", "bwrap"), default="auto")
    p_run.add_argument("--network", choices=("off", "allowlist", "on"), default="off")
    p_run.add_argument("--workspace", default=".")
    p_run.add_argument("--allow-domain", action="append", default=None)
    p_run.add_argument("command", nargs=argparse.REMAINDER)

    ns = parser.parse_args(argv)
    if not ns.action:
        parser.print_help()
        return 0

    try:
        if ns.action == "profile":
            domains = tuple(ns.allow_domain) if ns.allow_domain else None
            prof = build_profile(workspace=ns.workspace, network=ns.network, allowed_domains=domains)
            if ns.write:
                out_p = Path(ns.write).expanduser()
                out_p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                out_p.write_text(json.dumps(prof.to_dict(), indent=2) + "\n", encoding="utf-8")
                sys.stdout.write(f"Wrote sandbox profile: {out_p}\n")
                return 0
            if ns.format == "seatbelt":
                sys.stdout.write(render_seatbelt_profile(prof))
            elif ns.format == "srt":
                sys.stdout.write(json.dumps(render_srt_config(prof), indent=2) + "\n")
            else:
                sys.stdout.write(json.dumps(prof.to_dict(), indent=2) + "\n")
            return 0

        if ns.action == "probe":
            ok, details = run_sandbox_probe(backend=ns.backend, workspace=ns.workspace)
            status = "PASSED" if ok else "FAILED"
            sys.stdout.write(f"OS Sandbox Probe {status} ({details['backend']}): {json.dumps(details)}\n")
            return 0 if ok else 1

        if ns.action == "run":
            cmd = list(ns.command)
            if cmd and cmd[0] == "--":
                cmd = cmd[1:]
            if not cmd:
                sys.stderr.write("Error: specify a command after '--'.\n")
                return 2
            domains = tuple(ns.allow_domain) if ns.allow_domain else None
            prof = build_profile(workspace=ns.workspace, network=ns.network, allowed_domains=domains)
            proc = run_sandboxed(cmd, prof, backend=ns.backend)
            return proc.returncode

    except SandboxError as exc:
        sys.stderr.write(f"Sandbox error (fail-closed): {exc}\n")
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(cli_main())
