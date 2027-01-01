"""TDD tests for Sprint 2 Workstream 2.1: First-Class OS Sandbox Integration (--with-sandbox).

Covers:
- Deny-default Seatbelt (.sb) profile generation on macOS (sandbox-exec)
- Minimal bind-mount namespace argv generation on Linux (bubblewrap / bwrap)
- @anthropic-ai/sandbox-runtime (srt) JSON profile generation with domain allowlists
- Honest backend network guarantees (allowlist fails closed without srt proxy)
- Environment variable scrubbing and SSH/Docker socket isolation
- Fail-closed behavior on missing backend or unsupported Windows platform + SANDBOX_DENY audit logging
- Live kernel-enforced escape probe on macOS sandbox-exec / Linux bwrap
- CLI (harness-kit sandbox profile|probe|run) and verify-machine.sh / install.sh --with-sandbox integration
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
SCRIPTS_DIR = TESTS_DIR.parent
REPO_ROOT = SCRIPTS_DIR.parent.parent
SANDBOX_PATH = SCRIPTS_DIR / "harness_sandbox.py"
AUDIT_PATH = SCRIPTS_DIR / "harness_audit.py"


def load_sandbox():
    spec = importlib.util.spec_from_file_location("harness_sandbox_test", SANDBOX_PATH)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def load_audit():
    spec = importlib.util.spec_from_file_location("harness_audit_sb_test", AUDIT_PATH)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def sb_env(tmp_path, monkeypatch):
    home = tmp_path / "home"
    xdg_cfg = tmp_path / "xdg_config"
    xdg_state = tmp_path / "xdg_state"
    work = tmp_path / "work"
    for d in (home, xdg_cfg, xdg_state, work):
        d.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg_cfg))
    monkeypatch.setenv("XDG_STATE_HOME", str(xdg_state))
    return {"home": home, "xdg_cfg": xdg_cfg, "xdg_state": xdg_state, "work": work}


class TestSandboxProfilesAndEnvScrubbing:
    def test_seatbelt_profile_is_deny_default_and_blocks_secrets_and_harness_state(self, sb_env):
        sb = load_sandbox()
        assert sb.ACTIVE is True
        prof = sb.build_profile(workspace=sb_env["work"], network="off")
        seatbelt = sb.render_seatbelt_profile(prof)
        assert "(version 1)" in seatbelt
        assert "(deny default)" in seatbelt
        assert str(sb_env["work"].resolve()) in seatbelt
        assert ".ssh" in seatbelt
        assert ".aws" in seatbelt
        assert ".gnupg" in seatbelt
        assert "agent-harness-kit" in seatbelt
        assert "docker.sock" in seatbelt
        assert "(deny network*)" in seatbelt

    def test_bwrap_argv_uses_minimal_namespace_and_unshares_network(self, sb_env):
        sb = load_sandbox()
        prof = sb.build_profile(workspace=sb_env["work"], network="off")
        argv = sb.build_bwrap_argv(prof, ["echo", "hello"], bwrap_bin="/usr/bin/bwrap")
        assert argv[0] == "/usr/bin/bwrap"
        assert "--die-with-parent" in argv
        assert "--unshare-net" in argv
        assert "--tmpfs" in argv
        assert "--bind" in argv
        ws_str = str(sb_env["work"].resolve())
        assert ws_str in argv
        assert argv[-2:] == ["echo", "hello"]

        # When workspace_root is HOME, existing denied paths inside HOME are re-masked AFTER --bind HOME
        (sb_env["home"] / ".ssh").mkdir(parents=True, exist_ok=True)
        prof_home = sb.build_profile(workspace=sb_env["home"], network="off", tmpdir=sb_env["work"])
        argv_home = sb.build_bwrap_argv(prof_home, ["echo", "hi"], bwrap_bin="/usr/bin/bwrap")
        bind_idx = argv_home.index("--bind")
        ssh_str = str((sb_env["home"] / ".ssh").resolve())
        assert ssh_str in argv_home[bind_idx + 3 :], "Denied path inside HOME workspace must be re-masked after --bind"
        assert str(sb_env["work"].resolve()) in argv_home
        # Non-system Python prefix (e.g. /opt/hostedtoolcache or uv) is exposed read-only
        assert str(Path(sys.base_prefix).resolve(strict=False)) in argv_home or str(Path(sys.base_prefix).resolve(strict=False)).startswith(("/usr", "/bin", "/lib"))

    def test_srt_json_profile_includes_domain_allowlist_and_deny_read(self, sb_env):
        sb = load_sandbox()
        prof = sb.build_profile(
            workspace=sb_env["work"],
            network="allowlist",
            allowed_domains=("github.com", "pypi.org"),
        )
        cfg = sb.render_srt_config(prof)
        assert cfg["network"]["allowedDomains"] == ["github.com", "pypi.org"]
        assert str(sb_env["work"].resolve()) in cfg["filesystem"]["allowWrite"]
        deny_read = cfg["filesystem"]["denyRead"]
        assert any(".ssh" in p for p in deny_read)
        assert any("agent-harness-kit" in p for p in deny_read)
        assert any("docker.sock" in p for p in deny_read)
        assert any("docker.sock" in p for p in cfg["filesystem"]["denyWrite"])

    def test_network_allowlist_fails_closed_on_backends_without_proxy(self, sb_env):
        sb = load_sandbox()
        prof = sb.build_profile(workspace=sb_env["work"], network="allowlist", allowed_domains=("github.com",))
        with pytest.raises(sb.SandboxError, match="domain-level"):
            sb.validate_backend_capabilities("sandbox-exec", prof)
        with pytest.raises(sb.SandboxError, match="domain-level"):
            sb.validate_backend_capabilities("bwrap", prof)
        # srt supports domain allowlist
        sb.validate_backend_capabilities("srt", prof)

    def test_env_scrubbing_removes_secrets_and_sockets(self):
        sb = load_sandbox()
        dirty = {
            "PATH": "/usr/bin:/bin",
            "HOME": "/tmp/home",
            "AWS_SECRET_ACCESS_KEY": "supersecret",
            "AWS_SESSION_TOKEN": "tok",
            "GITHUB_TOKEN": "ghp_12345",
            "GH_TOKEN": "ghp_67890",
            "ANTHROPIC_API_KEY": "sk-ant-123",
            "OPENAI_API_KEY": "sk-123",
            "SSH_AUTH_SOCK": "/tmp/ssh-agent.sock",
            "DOCKER_HOST": "unix:///var/run/docker.sock",
            "HFY_ALLOW_HARNESS_EDIT": "1",
            "HFY_AUDIT_DISABLED": "1",
            "SAFE_APP_VAR": "keep-me",
        }
        cleaned = sb.scrub_sandbox_env(dirty)
        assert cleaned["PATH"] == "/usr/bin:/bin"
        assert cleaned["SAFE_APP_VAR"] == "keep-me"
        for stripped in (
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "GITHUB_TOKEN",
            "GH_TOKEN",
            "ANTHROPIC_API_KEY",
            "OPENAI_API_KEY",
            "SSH_AUTH_SOCK",
            "DOCKER_HOST",
            "HFY_ALLOW_HARNESS_EDIT",
            "HFY_AUDIT_DISABLED",
        ):
            assert stripped not in cleaned


class TestSandboxFailClosedAndAudit:
    def test_windows_platform_fails_closed(self, sb_env, monkeypatch):
        sb = load_sandbox()
        monkeypatch.setattr(sys, "platform", "win32")
        with pytest.raises(sb.SandboxError, match="unsupported"):
            sb.detect_backend(preferred="auto", network="off")

    def test_missing_backend_fails_closed_and_logs_sandbox_deny_audit(self, sb_env, monkeypatch):
        sb = load_sandbox()
        audit = load_audit()
        monkeypatch.setattr(shutil, "which", lambda _: None)
        rc = sb.cli_main(["run", "--workspace", str(sb_env["work"]), "--", "echo", "hi"])
        assert rc != 0
        audit_file = sb_env["xdg_state"] / "agent-harness-kit" / "audit.jsonl"
        assert audit_file.is_file()
        entries = [json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert any(e["event"] == "SANDBOX_DENY" and e["decision"] == "deny" for e in entries)
        valid, report = audit.verify_audit_chain(audit_file)
        assert valid is True and report["errors"] == []


class TestLiveKernelSandboxProbe:
    def test_live_os_sandbox_blocks_secret_reads_and_allows_workspace_write(self, sb_env):
        sb = load_sandbox()
        if sys.platform == "darwin" and shutil.which("sandbox-exec"):
            backend = "sandbox-exec"
        elif sys.platform.startswith("linux") and shutil.which("bwrap"):
            backend = "bwrap"
        else:
            pytest.skip("Explicit skip: neither macOS sandbox-exec nor Linux bwrap available on this runner")

        ok, details = sb.run_sandbox_probe(backend=backend, workspace=sb_env["work"])
        assert ok is True, f"Live sandbox probe failed on {backend}: {details}"
        assert details["secret_read_blocked"] is True
        assert details["state_read_blocked"] is True
        assert details["workspace_write_ok"] is True
        assert details["env_scrubbed"] is True


class TestSandboxCLIAndScriptsIntegration:
    def test_harness_kit_sandbox_profile_and_probe_cli(self, sb_env):
        env = {
            "HOME": str(sb_env["home"]),
            "XDG_CONFIG_HOME": str(sb_env["xdg_cfg"]),
            "XDG_STATE_HOME": str(sb_env["xdg_state"]),
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "PYTHONPATH": str(REPO_ROOT),
        }
        p = subprocess.run(
            [sys.executable, "-m", "harness_kit.cli", "sandbox", "profile", "--workspace", str(sb_env["work"]), "--format", "json"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(p.stdout)
        assert data["network"] == "off"
        assert str(sb_env["work"].resolve()) == data["workspace_root"]

        if (sys.platform == "darwin" and shutil.which("sandbox-exec")) or (
            sys.platform.startswith("linux") and shutil.which("bwrap")
        ):
            p2 = subprocess.run(
                [sys.executable, "-m", "harness_kit.cli", "sandbox", "probe", "--workspace", str(sb_env["work"])],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            assert "PASSED" in p2.stdout

    def test_install_and_verify_with_sandbox_flag(self, sb_env):
        if not ((sys.platform == "darwin" and shutil.which("sandbox-exec")) or (sys.platform.startswith("linux") and shutil.which("bwrap"))):
            pytest.skip("Explicit skip: no native OS sandbox binary on this runner")
        env = {
            "HOME": str(sb_env["home"]),
            "XDG_CONFIG_HOME": str(sb_env["xdg_cfg"]),
            "XDG_STATE_HOME": str(sb_env["xdg_state"]),
            "T3CODE_HOME": str(sb_env["home"] / ".t3code"),
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        }
        subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "t3code", "--with-sandbox"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        prof_file = sb_env["xdg_cfg"] / "agent-harness-kit" / "sandbox-profile.json"
        assert prof_file.is_file()
        subprocess.run(
            ["bash", str(REPO_ROOT / "verify-machine.sh"), "--target", "t3code", "--skip-tests", "--skip-live", "--with-sandbox"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
