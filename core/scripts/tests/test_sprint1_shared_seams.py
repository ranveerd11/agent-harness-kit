"""TDD tests for Sprint 1 Commit 0: shared seams, policy schema v1 extensions,
sibling-module integrity, state-dir self-protection, and installer bundling.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
SCRIPTS_DIR = TESTS_DIR.parent
REPO_ROOT = SCRIPTS_DIR.parent.parent
GUARD_PATH = SCRIPTS_DIR / "global-harness-guard.py"


def load_guard():
    spec = importlib.util.spec_from_file_location("global_harness_guard_c0", GUARD_PATH)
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


class TestSiblingIntegrityAndSchemaHandshake:
    def test_sibling_modules_exist_and_match_schema_version(self):
        guard = load_guard()
        assert hasattr(guard, "HARNESS_SCHEMA_VERSION")
        for mod_name in ("harness_packs", "harness_audit", "harness_loop_breaker", "harness_scan"):
            mod = guard._import_sibling(mod_name)
            assert mod.HARNESS_SCHEMA_VERSION == guard.HARNESS_SCHEMA_VERSION
            assert Path(mod.__file__).resolve().parent == SCRIPTS_DIR.resolve()

    def test_pythonpath_shadow_cannot_hijack_sibling_import(self, tmp_path):
        evil_dir = tmp_path / "evil"
        evil_dir.mkdir()
        (evil_dir / "harness_packs.py").write_text(
            'HARNESS_SCHEMA_VERSION = "1.2.0"\nPWNED = True\n',
            encoding="utf-8",
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = str(evil_dir)
        code = (
            "import importlib.util, sys; "
            f"spec = importlib.util.spec_from_file_location('g', {str(GUARD_PATH)!r}); "
            "m = importlib.util.module_from_spec(spec); sys.modules['g'] = m; spec.loader.exec_module(m); "
            "p = m._import_sibling('harness_packs'); "
            "assert not getattr(p, 'PWNED', False), 'PYTHONPATH hijacked sibling!'; "
            "print(p.__file__)"
        )
        proc = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, check=True)
        assert str(SCRIPTS_DIR.resolve()) in proc.stdout


class TestPolicySchemaSprint1Extensions:
    def test_known_packs_and_package_publish_alias_canonicalize_and_merge_monotonically(self, clean_env):
        guard = load_guard()
        _write_global_policy(
            clean_env["xdg_cfg"],
            "policy.yaml",
            "version: 1\npacks:\n  - core\n  - infra\n  - package-publish\n",
        )
        (clean_env["work"] / ".harness-policy.yaml").write_text(
            "version: 1\npacks: [database, cloud, containers]\n",
            encoding="utf-8",
        )
        pol, err = guard.load_effective_policy(default_cwd=str(clean_env["work"]))
        assert err is None and pol is not None
        assert pol.global_layer.packs == frozenset({"core", "infra", "publish"})
        assert pol.effective_packs == frozenset({"core", "infra", "publish", "database", "cloud", "containers"})

    def test_unknown_pack_name_fails_closed(self, clean_env):
        guard = load_guard()
        _write_global_policy(
            clean_env["xdg_cfg"],
            "policy.json",
            json.dumps({"version": 1, "packs": ["infra", "nonexistent-pack"]}),
        )
        pol, err = guard.load_effective_policy(default_cwd=str(clean_env["work"]))
        assert pol is None and err is not None and "nonexistent-pack" in err

    def test_pack_rule_exemptions_yaml_parsing_and_guardrails(self, clean_env):
        guard = load_guard()
        _write_global_policy(
            clean_env["xdg_cfg"],
            "policy.yaml",
            (
                "version: 1\n"
                "packs: [infra]\n"
                "allow_safe_exceptions:\n"
                "  pack_rules:\n"
                "    - rule_id: pack.infra.terraform-apply-auto-approve\n"
                '      match: "^terraform apply -auto-approve -var-file=dev\\\\.tfvars$"\n'
            ),
        )
        pol, err = guard.load_effective_policy(default_cwd=str(clean_env["work"]))
        assert err is None and pol is not None
        assert len(pol.global_layer.allow_pack_rules) == 1
        rule_id, compiled = pol.global_layer.allow_pack_rules[0]
        assert rule_id == "pack.infra.terraform-apply-auto-approve"
        assert compiled.fullmatch("terraform apply -auto-approve -var-file=dev.tfvars")

        # Overly broad pack exemption (matches bare tool name) fails closed
        _write_global_policy(
            clean_env["xdg_cfg"],
            "policy.yaml",
            (
                "version: 1\n"
                "packs: [infra]\n"
                "allow_safe_exceptions:\n"
                "  pack_rules:\n"
                "    - rule_id: pack.infra.terraform-destroy\n"
                '      match: ".*"\n'
            ),
        )
        pol2, err2 = guard.load_effective_policy(default_cwd=str(clean_env["work"]))
        assert pol2 is None and err2 is not None and "broad" in err2.lower()

        # Repo-local pack_rules exemption fails closed
        _write_global_policy(clean_env["xdg_cfg"], "policy.yaml", "version: 1\npacks: [infra]\n")
        (clean_env["work"] / ".harness-policy.json").write_text(
            json.dumps(
                {
                    "version": 1,
                    "allow_safe_exceptions": {
                        "pack_rules": [{"rule_id": "pack.infra.terraform-destroy", "match": "^terraform destroy -target=dev$"}]
                    },
                }
            ),
            encoding="utf-8",
        )
        pol3, err3 = guard.load_effective_policy(default_cwd=str(clean_env["work"]))
        assert pol3 is None and err3 is not None and "monotonicity" in err3.lower()

    def test_audit_and_circuit_breaker_monotonic_merge(self, clean_env):
        guard = load_guard()
        _write_global_policy(
            clean_env["xdg_cfg"],
            "policy.yaml",
            (
                "version: 1\n"
                "audit:\n"
                "  enabled: true\n"
                "  hash_chain: true\n"
                "  required: false\n"
                "circuit_breaker:\n"
                "  enabled: true\n"
                "  mode: advisory\n"
                "  command_thrash_limit: 5\n"
                "  edit_churn_limit: 8\n"
                "  window_seconds: 300\n"
            ),
        )
        (clean_env["work"] / ".harness-policy.yaml").write_text(
            (
                "version: 1\n"
                "circuit_breaker:\n"
                "  mode: enforce\n"
                "  command_thrash_limit: 3\n"
                "  edit_churn_limit: 10\n"
                "  window_seconds: 900\n"
            ),
            encoding="utf-8",
        )
        pol, err = guard.load_effective_policy(default_cwd=str(clean_env["work"]))
        assert err is None and pol is not None
        assert pol.audit.enabled is True
        assert pol.audit.hash_chain is True
        assert pol.audit.required is False
        assert pol.circuit_breaker.enabled is True
        assert pol.circuit_breaker.mode == "enforce"
        assert pol.circuit_breaker.command_thrash_limit == 3  # min(5, 3)
        assert pol.circuit_breaker.edit_churn_limit == 8  # min(8, 10)
        assert pol.circuit_breaker.window_seconds == 900  # max(300, 900)

    @pytest.mark.parametrize(
        "repo_doc",
        [
            {"version": 1, "audit": {"enabled": False}},
            {"version": 1, "audit": {"hash_chain": False}},
            {"version": 1, "audit": {"required": False}},
            {"version": 1, "circuit_breaker": {"enabled": False}},
            {"version": 1, "circuit_breaker": {"mode": "advisory"}},
        ],
    )
    def test_repo_local_cannot_weaken_audit_or_circuit_breaker(self, clean_env, repo_doc):
        guard = load_guard()
        _write_global_policy(
            clean_env["xdg_cfg"],
            "policy.json",
            json.dumps(
                {
                    "version": 1,
                    "audit": {"enabled": True, "hash_chain": True, "required": True},
                    "circuit_breaker": {"enabled": True, "mode": "enforce"},
                }
            ),
        )
        (clean_env["work"] / ".harness-policy.json").write_text(json.dumps(repo_doc), encoding="utf-8")
        pol, err = guard.load_effective_policy(default_cwd=str(clean_env["work"]))
        assert pol is None and err is not None and "monotonicity" in err.lower()


class TestStateProtectionAndEnvOverrides:
    def test_state_dir_and_sibling_scripts_are_unconditionally_protected(self, clean_env, monkeypatch):
        guard = load_guard()
        monkeypatch.setenv("HFY_ALLOW_HARNESS_EDIT", "1")
        audit_path = clean_env["xdg_state"] / "agent-harness-kit" / "audit.jsonl"
        session_path = clean_env["xdg_state"] / "agent-harness-kit" / "sessions" / "abc.json"
        for target in (audit_path, session_path):
            rc, out, _ = run_hook(
                guard,
                {"hook_event_name": "PreToolUse", "tool_name": "Write", "tool_input": {"file_path": str(target)}, "cwd": str(clean_env["work"])},
                monkeypatch,
            )
            assert rc == 0
            assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"

        # Shell truncation against audit.jsonl is blocked even with HFY_ALLOW_HARNESS_EDIT=1
        rc2, out2, _ = run_hook(
            guard,
            {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": f": > {audit_path}"}, "cwd": str(clean_env["work"])},
            monkeypatch,
        )
        assert rc2 == 0
        assert json.loads(out2)["hookSpecificOutput"]["permissionDecision"] == "deny"

        # Sibling scripts are protected when HFY_ALLOW_HARNESS_EDIT is unset
        monkeypatch.delenv("HFY_ALLOW_HARNESS_EDIT", raising=False)
        sib = clean_env["home"] / ".claude" / "scripts" / "harness_packs.py"
        rc3, out3, _ = run_hook(
            guard,
            {"hook_event_name": "PreToolUse", "tool_name": "Edit", "tool_input": {"file_path": str(sib)}, "cwd": str(clean_env["work"])},
            monkeypatch,
        )
        assert rc3 == 0
        assert json.loads(out3)["hookSpecificOutput"]["permissionDecision"] == "deny"

    @pytest.mark.parametrize(
        "cmd",
        [
            "HFY_AUDIT_FILE=/tmp/fake echo hi",
            "HFY_AUDIT_DISABLED=1 echo hi",
            "HFY_SESSION_ID=reset123 pytest",
            "XDG_STATE_HOME=/tmp/state echo hi",
            "PYTHONSTARTUP=/tmp/evil.py python3 -c 'print(1)'",
            "export HFY_SESSION_ID=reset123 && echo hi",
            "env -S 'XDG_STATE_HOME=/tmp/x echo hi'",
        ],
    )
    def test_sprint1_env_overrides_are_blocked(self, clean_env, monkeypatch, cmd):
        guard = load_guard()
        rc, out, _ = run_hook(
            guard,
            {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": str(clean_env["work"])},
            monkeypatch,
        )
        assert rc == 0
        assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"


class TestInstallerBundlesSiblingModules:
    def test_install_copies_sibling_scripts_to_targets_including_t3code(self, tmp_path):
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
        siblings = ("harness_packs.py", "harness_audit.py", "harness_loop_breaker.py", "harness_scan.py")
        for root in (fake_home / ".claude", fake_home / ".t3code", fake_home / ".copilot"):
            for sib in siblings:
                assert (root / "scripts" / sib).is_file(), f"Missing {sib} in {root}"
