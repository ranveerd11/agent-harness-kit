"""TDD tests for Sprint 1 Workstream 1.2:
Verifiable SHA-256 hash-chained local audit log, cross-harness PostToolUse audit wiring,
concurrent multi-process append integrity, tamper detection, and `harness-kit audit` CLI.
"""

from __future__ import annotations

import csv
import importlib.util
import io
import json
import multiprocessing
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
SCRIPTS_DIR = TESTS_DIR.parent
REPO_ROOT = SCRIPTS_DIR.parent.parent
GUARD_PATH = SCRIPTS_DIR / "global-harness-guard.py"
SCRUBBER_PATH = SCRIPTS_DIR / "post-tool-secret-scrubber.py"
AUDIT_PATH = SCRIPTS_DIR / "harness_audit.py"


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _worker_append(args: tuple[str, int, int]) -> int:
    audit_file, worker_id, count = args
    os.environ["HFY_AUDIT_FILE"] = audit_file
    mod = _load_mod(f"harness_audit_w{worker_id}", AUDIT_PATH)
    ok_count = 0
    for i in range(count):
        ok, _ = mod.record_audit_event(
            event="PreToolUse",
            harness="claude",
            repo_root="/tmp/repo",
            session_id=f"sess-{worker_id}",
            tier_role="builder",
            tool_name="Bash",
            raw_command=f"echo worker-{worker_id}-item-{i}",
            decision="allow",
            rule_id="",
            latency_ms=1.25,
            enforcement="enforced",
        )
        if ok:
            ok_count += 1
    return ok_count


@pytest.fixture
def audit_env(tmp_path, monkeypatch):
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
    monkeypatch.delenv("HFY_AUDIT_FILE", raising=False)
    monkeypatch.delenv("HFY_TIER_ROLE", raising=False)
    audit_file = xdg_state / "agent-harness-kit" / "audit.jsonl"
    return {"home": home, "xdg_cfg": xdg_cfg, "xdg_state": xdg_state, "work": work, "audit_file": audit_file}


class TestPreAndPostToolAuditLogging:
    def test_pre_tool_logs_hash_chained_redacted_entry_with_0600_perms(self, audit_env, monkeypatch):
        guard = _load_mod("guard_audit_t1", GUARD_PATH)
        pdir = audit_env["xdg_cfg"] / "agent-harness-kit"
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "policy.json").write_text(json.dumps({"version": 1, "packs": ["infra"]}), encoding="utf-8")

        secret_token = "sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        payloads = [
            {
                "hook_event_name": "PreToolUse",
                "session_id": "sess-alpha",
                "tool_name": "Bash",
                "tool_input": {"command": f"echo {secret_token}"},
                "cwd": str(audit_env["work"]),
            },
            {
                "hook_event_name": "PreToolUse",
                "session_id": "sess-alpha",
                "tool_name": "Bash",
                "tool_input": {"command": "terraform destroy"},
                "cwd": str(audit_env["work"]),
            },
        ]
        for pl in payloads:
            monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(pl)))
            monkeypatch.setattr(sys, "stdout", io.StringIO())
            monkeypatch.setattr(sys, "stderr", io.StringIO())
            assert guard.main([]) == 0

        af = audit_env["audit_file"]
        assert af.is_file()
        assert stat.S_IMODE(af.stat().st_mode) == 0o600
        assert stat.S_IMODE(af.parent.stat().st_mode) == 0o700

        raw_content = af.read_text(encoding="utf-8")
        assert secret_token not in raw_content, "Raw secret leaked into audit.jsonl!"
        assert "[REDACTED:ANTHROPIC_KEY]" in raw_content

        rows = [json.loads(line) for line in raw_content.splitlines() if line.strip()]
        assert len(rows) == 2
        assert rows[0]["schema"] == 1
        assert rows[0]["event"] == "PreToolUse"
        assert rows[0]["session_id"] == "sess-alpha"
        assert rows[0]["decision"] == "allow"
        assert rows[0]["prev_hash"] == "0" * 64
        assert len(rows[0]["entry_hash"]) == 64

        assert rows[1]["decision"] == "deny"
        assert rows[1]["rule_id"] == "pack.infra.terraform-destroy"
        assert rows[1]["prev_hash"] == rows[0]["entry_hash"]
        assert rows[1]["latency_ms"] >= 0

    def test_global_pack_exemption_logged_with_exempted_by_global(self, audit_env, monkeypatch):
        guard = _load_mod("guard_audit_t2", GUARD_PATH)
        pdir = audit_env["xdg_cfg"] / "agent-harness-kit"
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "policy.json").write_text(
            json.dumps(
                {
                    "version": 1,
                    "packs": ["infra"],
                    "allow_safe_exceptions": {
                        "pack_rules": [
                            {
                                "rule_id": "pack.infra.terraform-apply-auto-approve",
                                "match": r"^terraform apply -auto-approve -var-file=dev\.tfvars$",
                            }
                        ]
                    },
                }
            ),
            encoding="utf-8",
        )
        pl = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "terraform apply -auto-approve -var-file=dev.tfvars"},
            "cwd": str(audit_env["work"]),
        }
        monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(pl)))
        monkeypatch.setattr(sys, "stdout", io.StringIO())
        monkeypatch.setattr(sys, "stderr", io.StringIO())
        assert guard.main([]) == 0

        rows = [json.loads(l) for l in audit_env["audit_file"].read_text(encoding="utf-8").splitlines() if l.strip()]
        assert len(rows) == 1
        assert rows[0]["decision"] == "allow"
        assert rows[0]["rule_id"] == "pack.infra.terraform-apply-auto-approve"
        assert rows[0]["exempted_by"] == "global"

    def test_post_tool_scrubber_logs_scrub_and_audit_only_protocols_and_never_suppresses_redaction(
        self, audit_env, monkeypatch
    ):
        scrubber = _load_mod("scrubber_audit_t1", SCRUBBER_PATH)
        gh_tok = "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD"
        # 1. Claude PostToolUse redaction logs decision=scrub, enforcement=enforced
        pl_claude = {
            "hook_event_name": "PostToolUse",
            "session_id": "s-post",
            "tool_name": "Bash",
            "tool_response": f"token={gh_tok}",
            "cwd": str(audit_env["work"]),
        }
        monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(pl_claude)))
        out = io.StringIO()
        monkeypatch.setattr(sys, "stdout", out)
        assert scrubber.main(["--protocol", "claude"]) == 0
        resp = json.loads(out.getvalue())
        assert "[REDACTED:GITHUB_TOKEN]" in resp["hookSpecificOutput"]["updatedToolOutput"]

        # 2. Copilot/OpenCode audit-only mode logs enforcement=none and returns {}
        pl_cop = {
            "hookEventName": "postToolUse",
            "sessionId": "s-cop",
            "toolName": "bash",
            "toolOutput": "pytest passed",
            "workingDirectory": str(audit_env["work"]),
        }
        monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(pl_cop)))
        out2 = io.StringIO()
        monkeypatch.setattr(sys, "stdout", out2)
        assert scrubber.main(["--protocol", "copilot"]) == 0
        assert json.loads(out2.getvalue()) == {}

        rows = [json.loads(l) for l in audit_env["audit_file"].read_text(encoding="utf-8").splitlines() if l.strip()]
        assert len(rows) == 2
        assert rows[0]["event"] == "PostToolUse"
        assert rows[0]["decision"] == "scrub"
        assert rows[0]["enforcement"] == "enforced"
        assert gh_tok not in audit_env["audit_file"].read_text(encoding="utf-8")
        assert rows[1]["event"] == "PostToolUse"
        assert rows[1]["harness"] == "copilot"
        assert rows[1]["enforcement"] == "none"

        # 3. Even if audit path is unwritable (e.g. points to a directory), redaction still succeeds!
        monkeypatch.setenv("HFY_AUDIT_FILE", str(audit_env["work"]))
        monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(pl_claude)))
        out3 = io.StringIO()
        monkeypatch.setattr(sys, "stdout", out3)
        assert scrubber.main(["--protocol", "claude"]) == 0
        assert "[REDACTED:GITHUB_TOKEN]" in json.loads(out3.getvalue())["hookSpecificOutput"]["updatedToolOutput"]


class TestConcurrencyTamperingRotationAndDegradedMode:
    def test_concurrent_multiprocess_writes_maintain_verifiable_hash_chain(self, audit_env):
        af = str(audit_env["audit_file"])
        ctx = multiprocessing.get_context("spawn")
        with ctx.Pool(processes=8) as pool:
            counts = pool.map(_worker_append, [(af, i, 15) for i in range(8)])
        assert sum(counts) == 120

        mod = _load_mod("harness_audit_verify", AUDIT_PATH)
        ok, report = mod.verify_audit_chain(Path(af))
        assert ok is True, f"Chain verification failed: {report}"
        assert report["entries"] == 120
        assert report["errors"] == []

    def test_tampering_modification_deletion_and_reordering_detected(self, audit_env):
        af = audit_env["audit_file"]
        mod = _load_mod("harness_audit_tamper", AUDIT_PATH)
        for i in range(4):
            ok, _ = mod.record_audit_event(
                event="PreToolUse",
                harness="claude",
                repo_root=str(audit_env["work"]),
                session_id="s1",
                tier_role="builder",
                tool_name="Bash",
                raw_command=f"echo step-{i}",
                decision="allow",
                rule_id="",
                latency_ms=1.0,
            )
            assert ok

        original_lines = af.read_text(encoding="utf-8").splitlines()
        assert len(original_lines) == 4
        ok, _ = mod.verify_audit_chain(af)
        assert ok is True

        # 1. Modify a field in line 2
        tampered = list(original_lines)
        obj = json.loads(tampered[1])
        obj["decision"] = "deny"
        tampered[1] = json.dumps(obj, sort_keys=True, separators=(",", ":"))
        af.write_text("\n".join(tampered) + "\n", encoding="utf-8")
        ok_mod, rep_mod = mod.verify_audit_chain(af)
        assert ok_mod is False and rep_mod["errors"]

        # 2. Delete middle line
        deleted = [original_lines[0], original_lines[2], original_lines[3]]
        af.write_text("\n".join(deleted) + "\n", encoding="utf-8")
        ok_del, rep_del = mod.verify_audit_chain(af)
        assert ok_del is False and rep_del["errors"]

        # 3. Reorder lines
        reordered = [original_lines[0], original_lines[2], original_lines[1], original_lines[3]]
        af.write_text("\n".join(reordered) + "\n", encoding="utf-8")
        ok_re, rep_re = mod.verify_audit_chain(af)
        assert ok_re is False and rep_re["errors"]

    def test_torn_tail_line_recovery_and_flagging(self, audit_env):
        af = audit_env["audit_file"]
        mod = _load_mod("harness_audit_torn", AUDIT_PATH)
        mod.record_audit_event(
            event="PreToolUse",
            harness="claude",
            repo_root=str(audit_env["work"]),
            session_id="s1",
            tier_role="",
            tool_name="Bash",
            raw_command="echo ok",
            decision="allow",
            rule_id="",
            latency_ms=0.5,
        )
        # Simulate crash mid-write leaving torn JSON without trailing newline
        with open(af, "ab") as f:
            f.write(b'{"schema":1,"ts":"2026-12-30","broken')

        ok, _ = mod.record_audit_event(
            event="PreToolUse",
            harness="claude",
            repo_root=str(audit_env["work"]),
            session_id="s1",
            tier_role="",
            tool_name="Bash",
            raw_command="echo recovered",
            decision="allow",
            rule_id="",
            latency_ms=0.6,
        )
        assert ok is True
        lines = [l for l in af.read_text(encoding="utf-8").splitlines() if l.strip()]
        last_entry = json.loads(lines[-1])
        assert last_entry.get("chain_recovery") == "torn_tail_detected"
        # Verification still flags the corrupted line cleanly
        ok_v, rep = mod.verify_audit_chain(af)
        assert ok_v is False and rep["errors"]

    def test_read_only_state_dir_respects_audit_required_flag(self, audit_env, monkeypatch):
        guard = _load_mod("guard_audit_ro", GUARD_PATH)
        # Point HFY_AUDIT_FILE at a directory so opening for append fails deterministically on all OSes
        monkeypatch.setenv("HFY_AUDIT_FILE", str(audit_env["work"]))

        pl = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "echo hi"},
            "cwd": str(audit_env["work"]),
        }
        # Default audit.required=false -> fails open with stderr warning
        monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(pl)))
        out = io.StringIO()
        err = io.StringIO()
        monkeypatch.setattr(sys, "stdout", out)
        monkeypatch.setattr(sys, "stderr", err)
        assert guard.main([]) == 0
        assert json.loads(out.getvalue()) == {}
        assert "audit" in err.getvalue().lower()

        # With audit.required=true -> fails closed
        pdir = audit_env["xdg_cfg"] / "agent-harness-kit"
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "policy.json").write_text(json.dumps({"version": 1, "audit": {"required": True}}), encoding="utf-8")
        monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(pl)))
        out2 = io.StringIO()
        err2 = io.StringIO()
        monkeypatch.setattr(sys, "stdout", out2)
        monkeypatch.setattr(sys, "stderr", err2)
        assert guard.main([]) == 0
        assert json.loads(out2.getvalue())["hookSpecificOutput"]["permissionDecision"] == "deny"


class TestAuditCLI:
    def test_cli_audit_summary_verify_and_formats(self, audit_env):
        af = audit_env["audit_file"]
        mod = _load_mod("harness_audit_cli_seed", AUDIT_PATH)
        os.environ["HFY_AUDIT_FILE"] = str(af)
        try:
            mod.record_audit_event(
                event="PreToolUse",
                harness="claude",
                repo_root=str(audit_env["work"]),
                session_id="s-cli",
                tier_role="builder",
                tool_name="Bash",
                raw_command="echo ok",
                decision="allow",
                rule_id="",
                latency_ms=4.2,
            )
            mod.record_audit_event(
                event="PreToolUse",
                harness="claude",
                repo_root=str(audit_env["work"]),
                session_id="s-cli",
                tier_role="builder",
                tool_name="Bash",
                raw_command="terraform destroy",
                decision="deny",
                rule_id="pack.infra.terraform-destroy",
                latency_ms=8.5,
            )
        finally:
            os.environ.pop("HFY_AUDIT_FILE", None)

        env = {
            "HOME": str(audit_env["home"]),
            "XDG_STATE_HOME": str(audit_env["xdg_state"]),
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "PYTHONPATH": str(REPO_ROOT),
        }

        # --verify-chain exits 0
        p_ver = subprocess.run(
            [sys.executable, "-m", "harness_kit.cli", "audit", "--verify-chain"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        assert "OK" in p_ver.stdout or "verified" in p_ver.stdout.lower()

        # --since 7d human summary shows p95 and rule
        p_sum = subprocess.run(
            [sys.executable, "-m", "harness_kit.cli", "audit", "--since", "7d"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        assert "pack.infra.terraform-destroy" in p_sum.stdout
        assert "p95" in p_sum.stdout.lower()

        # --format json
        p_json = subprocess.run(
            [sys.executable, "-m", "harness_kit.cli", "audit", "--format", "json"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        parsed_json = json.loads(p_json.stdout)
        assert parsed_json["summary"]["total"] == 2
        assert len(parsed_json["entries"]) == 2

        # --format csv
        p_csv = subprocess.run(
            [sys.executable, "-m", "harness_kit.cli", "audit", "--format", "csv"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        rows = list(csv.DictReader(io.StringIO(p_csv.stdout)))
        assert len(rows) == 2
        assert rows[1]["rule_id"] == "pack.infra.terraform-destroy"

        # --format sarif
        p_sarif = subprocess.run(
            [sys.executable, "-m", "harness_kit.cli", "audit", "--format", "sarif"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        sarif = json.loads(p_sarif.stdout)
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"][0]["results"]) == 1
        assert sarif["runs"][0]["results"][0]["ruleId"] == "pack.infra.terraform-destroy"
