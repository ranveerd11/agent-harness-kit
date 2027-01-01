"""TDD tests for Sprint 2 Commit 2.0b: shared seams, schema 1.2.0 handshake,
sibling registry parity, monotonic policy extensions, sensitive state read
protection, human-only CLI blocking, and Sprint 2 audit event types.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
SCRIPTS_DIR = TESTS_DIR.parent
REPO_ROOT = SCRIPTS_DIR.parent.parent
GUARD_PATH = SCRIPTS_DIR / "global-harness-guard.py"
AAIF_SCRIPTS_DIR = REPO_ROOT / "packages" / "fail-closed-agent-guard" / "scripts"

EXPECTED_SIBLINGS = frozenset(
    {
        "harness_packs",
        "harness_audit",
        "harness_loop_breaker",
        "harness_scan",
        "harness_sandbox",
        "harness_allow_once",
        "harness_undo",
        "harness_sync",
    }
)


def load_guard():
    spec = importlib.util.spec_from_file_location("global_harness_guard_s2_c0", GUARD_PATH)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def run_hook(guard, payload: dict, monkeypatch, argv: list[str] | None = None) -> tuple[int, str, str]:
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    out = io.StringIO()
    err = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    rc = guard.main(argv or [])
    return rc, out.getvalue(), err.getvalue()


@pytest.fixture
def clean_env(tmp_path, monkeypatch):
    home = tmp_path / "home"
    xdg_cfg = tmp_path / "xdg_config"
    xdg_state = tmp_path / "xdg_state"
    work = tmp_path / "work"
    for d in (home, xdg_cfg, xdg_state, work):
        d.mkdir(parents=True, exist_ok=True)
    (work / ".git").mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg_cfg))
    monkeypatch.setenv("XDG_STATE_HOME", str(xdg_state))
    monkeypatch.delenv("HFY_POLICY_FILE", raising=False)
    monkeypatch.delenv("HFY_ALLOW_HARNESS_EDIT", raising=False)
    monkeypatch.delenv("HFY_TIER_ROLE", raising=False)
    monkeypatch.delenv("HFY_AUDIT_FILE", raising=False)
    return {"home": home, "xdg_cfg": xdg_cfg, "xdg_state": xdg_state, "work": work}


def _write_global_policy(xdg_cfg: Path, filename: str, content: str) -> Path:
    pdir = xdg_cfg / "agent-harness-kit"
    pdir.mkdir(parents=True, exist_ok=True)
    p = pdir / filename
    p.write_text(content, encoding="utf-8")
    return p


class TestSchemaAndSiblingRegistryParity:
    def test_schema_version_is_1_2_0_across_guard_and_all_siblings(self):
        guard = load_guard()
        assert guard.HARNESS_SCHEMA_VERSION == "1.2.0"
        assert guard._ALLOWED_SIBLINGS == EXPECTED_SIBLINGS
        for mod_name in sorted(EXPECTED_SIBLINGS):
            mod = guard._import_sibling(mod_name)
            assert mod.HARNESS_SCHEMA_VERSION == "1.2.0", f"{mod_name} schema mismatch"
            assert Path(mod.__file__).resolve().parent == SCRIPTS_DIR.resolve()

    def test_sibling_registries_agree_across_guard_installer_and_aaif(self):
        guard = load_guard()
        install_txt = (REPO_ROOT / "install.sh").read_text(encoding="utf-8")
        for mod_name in sorted(EXPECTED_SIBLINGS):
            fname = f"{mod_name}.py"
            assert (SCRIPTS_DIR / fname).is_file(), f"Missing canonical sibling {fname}"
            assert fname in guard.PROTECTED_HARNESS_FILENAMES, f"{fname} missing from PROTECTED_HARNESS_FILENAMES"
            assert (AAIF_SCRIPTS_DIR / fname).is_file(), f"{fname} missing from AAIF scripts/"
            assert (SCRIPTS_DIR / fname).read_bytes() == (AAIF_SCRIPTS_DIR / fname).read_bytes(), (
                f"AAIF drift detected for {fname}"
            )
            # Appears in both install_common_core and t3code installer paths
            occurrences = len(re.findall(rf"core/scripts/{re.escape(fname)}", install_txt))
            assert occurrences >= 2, f"{fname} must be copied in both common_core and t3code in install.sh"

    def test_non_overridable_denylist_is_compile_time_and_covers_critical_rules(self):
        guard = load_guard()
        assert isinstance(guard.NON_OVERRIDABLE_RULE_PREFIXES, frozenset)
        required_prefixes = {
            "core.rbac.",
            "core.secret.",
            "core.policy.self-protect",
            "core.harness.self-protect",
            "core.allow_once.self-approve",
            "core.human_only.",
            "core.env.spoof",
            "core.audit.required",
        }
        assert required_prefixes <= guard.NON_OVERRIDABLE_RULE_PREFIXES
        assert guard.is_non_overridable_rule("core.secret.path") is True
        assert guard.is_non_overridable_rule("core.allow_once.self-approve") is True
        assert guard.is_non_overridable_rule("pack.infra.terraform-destroy") is False


class TestSprint2PolicyExtensionsAndCompatibility:
    def test_v1_1_policy_loads_with_safe_sprint2_defaults(self, clean_env):
        guard = load_guard()
        _write_global_policy(
            clean_env["xdg_cfg"],
            "policy.yaml",
            "version: 1\npacks: [core, infra]\naudit:\n  enabled: true\n",
        )
        pol, err = guard.load_effective_policy(default_cwd=str(clean_env["work"]))
        assert err is None and pol is not None
        assert pol.sandbox.required is False
        assert pol.sandbox.backend == "auto"
        assert pol.sandbox.network == "off"
        assert pol.allow_once.enabled is True
        assert pol.allow_once.max_ttl_seconds == 300
        assert pol.allow_once.challenge_ttl_seconds == 300
        assert pol.undo.auto_snapshot is False
        assert pol.undo.max_snapshots == 20
        assert pol.undo.max_age_days == 7
        assert pol.sync.require_sha is True

    def test_sprint2_policy_sections_merge_monotonically(self, clean_env):
        guard = load_guard()
        _write_global_policy(
            clean_env["xdg_cfg"],
            "policy.json",
            json.dumps(
                {
                    "version": 1,
                    "sandbox": {"required": False, "backend": "auto", "network": "on", "allowed_domains": ["github.com", "pypi.org"]},
                    "allow_once": {"enabled": True, "max_ttl_seconds": 180, "challenge_ttl_seconds": 240},
                    "undo": {"auto_snapshot": False, "max_snapshots": 25, "max_age_days": 14},
                    "sync": {"require_sha": True, "allowed_urls": ["https://github.com/acme/"]},
                }
            ),
        )
        (clean_env["work"] / ".harness-policy.json").write_text(
            json.dumps(
                {
                    "version": 1,
                    "sandbox": {"required": True, "network": "allowlist", "allowed_domains": ["github.com"]},
                    "allow_once": {"max_ttl_seconds": 60, "challenge_ttl_seconds": 120},
                    "undo": {"auto_snapshot": True, "max_snapshots": 10, "max_age_days": 3},
                }
            ),
            encoding="utf-8",
        )
        pol, err = guard.load_effective_policy(default_cwd=str(clean_env["work"]))
        assert err is None and pol is not None
        assert pol.sandbox.required is True
        assert pol.sandbox.network == "allowlist"
        assert pol.sandbox.allowed_domains == ("github.com",)
        assert pol.allow_once.enabled is True
        assert pol.allow_once.max_ttl_seconds == 60
        assert pol.allow_once.challenge_ttl_seconds == 120
        assert pol.undo.auto_snapshot is True
        assert pol.undo.max_snapshots == 10
        assert pol.undo.max_age_days == 3

    @pytest.mark.parametrize(
        "repo_doc",
        [
            {"version": 1, "sandbox": {"required": False}},
            {"version": 1, "sandbox": {"network": "on"}},
            {"version": 1, "sandbox": {"allowed_domains": ["evil.example"]}},
            {"version": 1, "allow_once": {"enabled": True}},
            {"version": 1, "allow_once": {"max_ttl_seconds": 300}},
            {"version": 1, "undo": {"auto_snapshot": False}},
            {"version": 1, "sync": {"require_sha": False}},
        ],
    )
    def test_repo_local_cannot_weaken_sprint2_policy_settings(self, clean_env, repo_doc):
        guard = load_guard()
        _write_global_policy(
            clean_env["xdg_cfg"],
            "policy.json",
            json.dumps(
                {
                    "version": 1,
                    "sandbox": {"required": True, "network": "allowlist", "allowed_domains": ["github.com"]},
                    "allow_once": {"enabled": False, "max_ttl_seconds": 60},
                    "undo": {"auto_snapshot": True},
                    "sync": {"require_sha": True},
                }
            ),
        )
        (clean_env["work"] / ".harness-policy.json").write_text(json.dumps(repo_doc), encoding="utf-8")
        pol, err = guard.load_effective_policy(default_cwd=str(clean_env["work"]))
        assert pol is None and err is not None and "monotonicity" in err.lower()


class TestSensitiveStateReadProtectionAndHumanOnlyCLI:
    @pytest.mark.parametrize(
        "rel_path",
        [
            "challenges/abc123.json",
            "approvals/tok123.json",
            "snapshots/repo1/HEAD",
            "sync-backups/20270101/policy.yaml",
            "install_secret",
        ],
    )
    def test_agent_cannot_read_sensitive_state_subdirs_or_install_secret(self, clean_env, monkeypatch, rel_path):
        guard = load_guard()
        target = clean_env["xdg_state"] / "agent-harness-kit" / rel_path
        # Direct Read tool blocked
        rc, out, _ = run_hook(
            guard,
            {"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": str(target)}, "cwd": str(clean_env["work"])},
            monkeypatch,
        )
        assert rc == 0
        assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"

        # Shell cat blocked
        rc2, out2, _ = run_hook(
            guard,
            {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": f"cat {target}"}, "cwd": str(clean_env["work"])},
            monkeypatch,
        )
        assert rc2 == 0
        assert json.loads(out2)["hookSpecificOutput"]["permissionDecision"] == "deny"

    @pytest.mark.parametrize(
        "cmd",
        [
            "harness-kit allow-once ABC123",
            "agent-harness-kit allow-once ABC123 --ttl 60s",
            "python3 -m harness_kit.cli allow-once ABC123",
            "python3 -W ignore -m harness_kit.cli allow-once ABC123",
            "python3 -m harness_allow_once ABC123",
            "python3 -mharness_kit.cli allow-once ABC123",
            "python3 -um harness_kit.cli allow-once ABC123",
            "python3 -m harness_undo restore",
            "python3 -X dev core/scripts/harness_allow_once.py ABC123",
            "python3 -W default core/scripts/harness_undo.py restore",
            "bash -c 'harness-kit allow-once ABC123'",
            "env FOO=1 harness-kit allow-once ABC123",
            "harness-kit undo last",
            "agent-harness-kit undo",
            "harness-kit sync --from https://github.com/org/pol --ref main",
            "python3 core/scripts/harness_allow_once.py ABC123",
            "python3 core/scripts/harness_undo.py restore",
            "HFY_SANDBOX_DISABLE=1 echo hi",
            "HFY_ALLOW_ONCE_DISABLE=1 echo hi",
            "HARNESS_KIT_BUNDLE_ROOT=/tmp/evil harness-kit doctor",
        ],
    )
    def test_agent_shell_cannot_invoke_human_only_clis_or_spoof_sprint2_env(self, clean_env, monkeypatch, cmd):
        guard = load_guard()
        rc, out, _ = run_hook(
            guard,
            {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": str(clean_env["work"])},
            monkeypatch,
        )
        assert rc == 0
        assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"

    def test_sprint2_audit_event_types_record_and_verify_chain(self, clean_env):
        guard = load_guard()
        audit_mod = guard._import_sibling("harness_audit")
        audit_file = str(clean_env["xdg_state"] / "agent-harness-kit" / "audit.jsonl")
        for ev, dec, rule in [
            ("ALLOW_ONCE_OVERRIDE", "allow", "pack.infra.terraform-destroy"),
            ("ALLOW_ONCE_DENIED", "deny", "core.allow_once.expired"),
            ("UNDO", "allow", "core.undo.restore"),
            ("SYNC", "allow", "core.sync.apply"),
            ("SANDBOX_DENY", "deny", "core.sandbox.missing-backend"),
        ]:
            assert ev in audit_mod.VALID_AUDIT_EVENTS
            ok, err = audit_mod.record_audit_event(
                event=ev,
                harness="claude",
                repo_root=str(clean_env["work"]),
                session_id="sess-s2",
                tier_role="builder",
                tool_name="Bash",
                raw_command="echo test",
                decision=dec,
                rule_id=rule,
                latency_ms=1.2,
                audit_file=audit_file,
            )
            assert ok and not err

        valid, report = audit_mod.verify_audit_chain(Path(audit_file))
        assert valid is True
        assert report["entries"] == 5
        assert report["errors"] == []

        # Secure state subdir helper rejects symlinks and overly permissive modes
        sub = audit_mod.ensure_secure_state_subdir("approvals")
        assert sub.is_dir()
        assert (os.lstat(sub).st_mode & 0o077) == 0
        os.chmod(sub, 0o755)
        with pytest.raises(OSError, match="unsafe permissions"):
            audit_mod.ensure_secure_state_subdir("approvals", create=False)
        os.chmod(sub, 0o700)
        sym = clean_env["xdg_state"] / "agent-harness-kit" / "challenges"
        sym.symlink_to(clean_env["work"])
        with pytest.raises(OSError, match="symlink"):
            audit_mod.ensure_secure_state_subdir("challenges")


class TestInstallerBundlesSprint2Siblings:
    def test_install_bundles_all_8_siblings_including_t3code(self, tmp_path):
        fake_home = tmp_path / "home"
        fake_home.mkdir()
        env = {
            "HOME": str(fake_home),
            "XDG_CONFIG_HOME": str(fake_home / ".config"),
            "T3CODE_HOME": str(fake_home / ".t3code"),
            "COPILOT_HOME": str(fake_home / ".copilot"),
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        }
        subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "claude-code,t3code,copilot"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        for root in (fake_home / ".claude", fake_home / ".t3code", fake_home / ".copilot"):
            for mod_name in sorted(EXPECTED_SIBLINGS):
                assert (root / "scripts" / f"{mod_name}.py").is_file(), f"Missing {mod_name}.py in {root}"
