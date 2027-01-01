"""TDD tests for Sprint 2 Workstream 2.2: Time-Boxed Short-Code allow-once Break-Glass UX.

Covers Advisor B1-B4 & testing blind spots:
- Guard issues 6-char HMAC(install_secret, nonce || binding_hash) challenge stored 0600 under challenges/
- Challenge code is NOT offline-forgeable from (repo_root, command, rule_id)
- CLI looks up pending challenge by code (never recomputes), rate-limits failed lookups, requires
  interactive TTY + explicit human echo of exact command bytes
- Single-use atomic consumption via flock + unlink, logging ALLOW_ONCE_OVERRIDE in hash-chained audit.jsonl
- Replay rejection, concurrent double-consume race, fake-clock TTL expiry, wrong cwd, 1-byte command diff,
  symlinked state dir, wrong file mode (0644), Windows fail-closed
- Non-overridable rules never emit challenge codes; wrapper/subshell/inline self-approval blocked
- Cross-harness deny formatting parity across all supported protocols
"""

from __future__ import annotations

import concurrent.futures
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
AO_PATH = SCRIPTS_DIR / "harness_allow_once.py"
AUDIT_PATH = SCRIPTS_DIR / "harness_audit.py"

CODE_RE = re.compile(r"harness-kit allow-once ([A-Z2-7]{6})\b")


def load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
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
def ao_env(tmp_path, monkeypatch):
    home = tmp_path / "home"
    xdg_cfg = tmp_path / "xdg_config"
    xdg_state = tmp_path / "xdg_state"
    work = tmp_path / "work"
    sub = work / "sub"
    for d in (home, xdg_cfg, xdg_state, work, sub):
        d.mkdir(parents=True, exist_ok=True)
    (work / ".git").mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg_cfg))
    monkeypatch.setenv("XDG_STATE_HOME", str(xdg_state))
    monkeypatch.delenv("HFY_POLICY_FILE", raising=False)
    monkeypatch.delenv("HFY_ALLOW_HARNESS_EDIT", raising=False)
    monkeypatch.delenv("HFY_TIER_ROLE", raising=False)
    monkeypatch.delenv("HFY_AUDIT_FILE", raising=False)
    monkeypatch.delenv("CLAUDECODE", raising=False)
    return {"home": home, "xdg_cfg": xdg_cfg, "xdg_state": xdg_state, "work": work, "sub": sub}


def _extract_code(reason: str) -> str:
    m = CODE_RE.search(reason)
    assert m, f"Expected 6-char allow-once code in deny reason, got: {reason!r}"
    return m.group(1)


class TestChallengeEmissionAndNonOverridableRules:
    def test_eligible_deny_emits_nonce_hmac_challenge_and_is_not_predictable(self, ao_env, monkeypatch):
        guard = load_mod("guard_ao_1", GUARD_PATH)
        ao = load_mod("ao_mod_1", AO_PATH)
        assert ao.ACTIVE is True

        payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "git push --force origin feat"},
            "cwd": str(ao_env["work"]),
        }
        rc1, out1, _ = run_hook(guard, payload, monkeypatch)
        assert rc1 == 0
        reason1 = json.loads(out1)["hookSpecificOutput"]["permissionDecisionReason"]
        code1 = _extract_code(reason1)

        # Second identical call generates a fresh nonce -> different HMAC challenge code
        rc2, out2, _ = run_hook(guard, payload, monkeypatch)
        assert rc2 == 0
        reason2 = json.loads(out2)["hookSpecificOutput"]["permissionDecisionReason"]
        code2 = _extract_code(reason2)
        assert code1 != code2, "Challenge code must use a fresh random nonce so it is not offline-computable"

        chal_file = ao_env["xdg_state"] / "agent-harness-kit" / "challenges" / f"{code1}.json"
        assert chal_file.is_file()
        assert (os.lstat(chal_file).st_mode & 0o777) == 0o600
        secret_file = ao_env["xdg_state"] / "agent-harness-kit" / "install_secret"
        assert secret_file.is_file()
        assert (os.lstat(secret_file).st_mode & 0o777) == 0o600

    @pytest.mark.parametrize(
        "payload_builder",
        [
            lambda e: {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "cat ~/.ssh/id_rsa"}, "cwd": str(e["work"])},
            lambda e: {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "harness-kit allow-once ABCDEF"}, "cwd": str(e["work"])},
            lambda e: {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "HFY_AUDIT_DISABLED=1 echo hi"}, "cwd": str(e["work"])},
            lambda e: {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": f": > {e['xdg_state'] / 'agent-harness-kit' / 'audit.jsonl'}"}, "cwd": str(e["work"])},
        ],
    )
    def test_non_overridable_denies_never_emit_challenge_codes(self, ao_env, monkeypatch, payload_builder):
        guard = load_mod("guard_ao_nonov", GUARD_PATH)
        rc, out, _ = run_hook(guard, payload_builder(ao_env), monkeypatch)
        assert rc == 0
        reason = json.loads(out)["hookSpecificOutput"]["permissionDecisionReason"]
        assert not CODE_RE.search(reason), f"Non-overridable deny must not emit allow-once code: {reason}"

    def test_cross_harness_deny_output_surfaces_challenge_code(self, ao_env, monkeypatch):
        guard = load_mod("guard_ao_xharness", GUARD_PATH)
        cmd = "git push --force origin feat"
        cases = [
            (["--protocol", "claude"], {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": str(ao_env["work"])}, lambda rc, out, err: json.loads(out)["hookSpecificOutput"]["permissionDecisionReason"]),
            (["--protocol", "agy"], {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}, "cwd": str(ao_env["work"])}, lambda rc, out, err: json.loads(out)["reason"]),
            (["--protocol", "opencode"], {"protocol": "opencode", "hook": "tool.execute.before", "tool": "bash", "args": {"command": cmd}, "cwd": str(ao_env["work"])}, lambda rc, out, err: json.loads(out)["reason"]),
            (["--protocol", "codex"], {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": str(ao_env["work"])}, lambda rc, out, err: (err if rc == 2 else "")),
            (["--protocol", "grok"], {"hookEventName": "PreToolUse", "toolName": "Bash", "toolInput": {"command": cmd}, "cwd": str(ao_env["work"])}, lambda rc, out, err: json.loads(out)["reason"]),
            (["--protocol", "copilot"], {"toolName": "bash", "toolArgs": json.dumps({"command": cmd}), "cwd": str(ao_env["work"])}, lambda rc, out, err: json.loads(out)["permissionDecisionReason"]),
        ]
        for argv, payload, extract_reason in cases:
            rc, out, err = run_hook(guard, payload, monkeypatch, argv=argv)
            _extract_code(extract_reason(rc, out, err))


class TestAllowOnceApprovalConsumptionAndSecurityInvariants:
    def test_full_approve_consume_single_use_and_audit_chain(self, ao_env, monkeypatch):
        guard = load_mod("guard_ao_flow", GUARD_PATH)
        ao = load_mod("ao_mod_flow", AO_PATH)
        audit = load_mod("audit_ao_flow", AUDIT_PATH)

        cmd = "git push --force origin feat"
        payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": cmd},
            "cwd": str(ao_env["work"]),
        }
        # 1. Blocked initially with challenge code
        _, out1, _ = run_hook(guard, payload, monkeypatch)
        code = _extract_code(json.loads(out1)["hookSpecificOutput"]["permissionDecisionReason"])

        # 2. Wrong command confirmation rejected
        with pytest.raises(ao.AllowOnceError, match="confirmation"):
            ao.approve_challenge(
                code,
                ttl_seconds=60,
                confirm_input="git push --force origin wrong",
                require_tty=False,
            )

        # 3. Exact command echo succeeds and writes 0600 approval token
        tok_path = ao.approve_challenge(code, ttl_seconds=60, confirm_input=cmd, require_tty=False)
        assert tok_path.is_file()
        assert (os.lstat(tok_path).st_mode & 0o777) == 0o600

        # 4. Next exact matching call is ALLOWED and token is immediately consumed
        rc2, out2, _ = run_hook(guard, payload, monkeypatch)
        assert rc2 == 0 and json.loads(out2) == {}
        assert not tok_path.exists(), "Single-use token must be deleted on consumption"

        # 5. Replay immediately fails (denied again)
        rc3, out3, _ = run_hook(guard, payload, monkeypatch)
        assert rc3 == 0
        assert json.loads(out3)["hookSpecificOutput"]["permissionDecision"] == "deny"

        # 6. Audit log contains ALLOW_ONCE_OVERRIDE and valid SHA-256 chain
        audit_file = ao_env["xdg_state"] / "agent-harness-kit" / "audit.jsonl"
        entries = [json.loads(l) for l in audit_file.read_text(encoding="utf-8").splitlines() if l.strip()]
        assert any(e["event"] == "ALLOW_ONCE_OVERRIDE" and e["decision"] == "allow" for e in entries)
        valid, report = audit.verify_audit_chain(audit_file)
        assert valid is True and report["errors"] == []

    def test_binding_enforces_exact_command_bytes_cwd_and_expiry(self, ao_env, monkeypatch):
        guard = load_mod("guard_ao_bind", GUARD_PATH)
        ao = load_mod("ao_mod_bind", AO_PATH)

        cmd = "git push --force origin feat"
        payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": cmd},
            "cwd": str(ao_env["work"]),
        }
        _, out1, _ = run_hook(guard, payload, monkeypatch)
        code = _extract_code(json.loads(out1)["hookSpecificOutput"]["permissionDecisionReason"])
        ao.approve_challenge(code, ttl_seconds=60, confirm_input=cmd, require_tty=False, now=1000.0)

        # 1-byte command diff -> DENIED
        diff_payload = {**payload, "tool_input": {"command": "git push --force origin feat2"}}
        _, out_d, _ = run_hook(guard, diff_payload, monkeypatch)
        assert json.loads(out_d)["hookSpecificOutput"]["permissionDecision"] == "deny"

        # Wrong cwd -> DENIED
        cwd_payload = {**payload, "cwd": str(ao_env["sub"])}
        _, out_c, _ = run_hook(guard, cwd_payload, monkeypatch)
        assert json.loads(out_c)["hookSpecificOutput"]["permissionDecision"] == "deny"

        # Expired token (fake clock past 1060.0) -> DENIED
        consumed = ao.try_consume_approval(
            repo_root=str(ao_env["work"]),
            cwd=str(ao_env["work"]),
            command=cmd,
            rule_id="core.git.push",
            now=1061.0,
        )
        assert consumed is None

        # Effective policy max_ttl_seconds is enforced by approve_challenge
        pdir = ao_env["xdg_cfg"] / "agent-harness-kit"
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "policy.json").write_text(json.dumps({"version": 1, "allow_once": {"max_ttl_seconds": 30}}), encoding="utf-8")
        code_ttl = ao.issue_challenge(repo_root=str(ao_env["work"]), cwd=str(ao_env["work"]), command=cmd, rule_id="core.git.push")
        with pytest.raises(ao.AllowOnceError, match="max_ttl_seconds"):
            ao.approve_challenge(code_ttl, ttl_seconds=60, confirm_input=cmd, require_tty=False)

    def test_concurrent_double_consume_allows_strictly_once(self, ao_env):
        ao = load_mod("ao_mod_race", AO_PATH)
        cmd = "git push --force origin race"
        code = ao.issue_challenge(
            repo_root=str(ao_env["work"]),
            cwd=str(ao_env["work"]),
            command=cmd,
            rule_id="core.git.push",
            challenge_ttl_seconds=300,
        )
        ao.approve_challenge(code, ttl_seconds=120, confirm_input=cmd, require_tty=False)

        def _worker(_):
            return ao.try_consume_approval(
                repo_root=str(ao_env["work"]),
                cwd=str(ao_env["work"]),
                command=cmd,
                rule_id="core.git.push",
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            results = list(ex.map(_worker, range(6)))
        winners = [r for r in results if r is not None]
        assert len(winners) == 1, f"Expected exactly 1 consumer, got {len(winners)}"

    def test_wrong_mode_symlinked_dir_rate_limit_tty_and_windows_fail_closed(self, ao_env, monkeypatch):
        ao = load_mod("ao_mod_sec", AO_PATH)
        cmd = "git push --force origin sec"
        code = ao.issue_challenge(
            repo_root=str(ao_env["work"]),
            cwd=str(ao_env["work"]),
            command=cmd,
            rule_id="core.git.push",
        )
        tok_path = ao.approve_challenge(code, ttl_seconds=120, confirm_input=cmd, require_tty=False)

        # Unsafe token file permissions (0644) -> fail closed (rejected)
        os.chmod(tok_path, 0o644)
        assert (
            ao.try_consume_approval(
                repo_root=str(ao_env["work"]),
                cwd=str(ao_env["work"]),
                command=cmd,
                rule_id="core.git.push",
            )
            is None
        )

        # Rate-limiting on bad codes
        for _ in range(5):
            with pytest.raises(ao.AllowOnceError):
                ao.approve_challenge("ZZZZZZ", ttl_seconds=60, confirm_input="x", require_tty=False)
        with pytest.raises(ao.AllowOnceError, match="rate limit"):
            ao.approve_challenge("ZZZZZZ", ttl_seconds=60, confirm_input="x", require_tty=False)

        # Agent env var refused in CLI
        monkeypatch.setenv("HFY_TIER_ROLE", "builder")
        assert ao.cli_main(["ABC234"]) != 0
        monkeypatch.delenv("HFY_TIER_ROLE", raising=False)

        # Non-TTY stdin refused by default CLI
        monkeypatch.setattr(sys, "stdin", io.StringIO("x\n"))
        assert ao.cli_main(["ABC234"]) != 0

        # Symlinked approvals dir fails closed
        app_dir = ao_env["xdg_state"] / "agent-harness-kit" / "approvals"
        for child in app_dir.iterdir():
            child.unlink()
        app_dir.rmdir()
        app_dir.symlink_to(ao_env["work"])
        with pytest.raises(OSError, match="symlink"):
            ao.try_consume_approval(
                repo_root=str(ao_env["work"]),
                cwd=str(ao_env["work"]),
                command=cmd,
                rule_id="core.git.push",
            )

        # Windows platform fails closed
        monkeypatch.setattr(sys, "platform", "win32")
        assert ao.cli_main(["ABC234"]) != 0
