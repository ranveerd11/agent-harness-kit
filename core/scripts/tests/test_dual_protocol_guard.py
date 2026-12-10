"""Unified TDD tests for dual-protocol global-harness-guard.py (Claude Code + Antigravity)."""

from __future__ import annotations

import importlib.util
import io
import json
import sys
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent
GUARD_PATH = SCRIPTS_DIR / "global-harness-guard.py"


def load_guard():
    spec = importlib.util.spec_from_file_location("kit_global_harness_guard", GUARD_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["kit_global_harness_guard"] = mod
    spec.loader.exec_module(mod)
    return mod


def run_hook(guard, payload: dict | str, monkeypatch) -> dict:
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    stdin_buf = io.StringIO(raw)
    stdout_buf = io.StringIO()
    monkeypatch.setattr(sys, "stdin", stdin_buf)
    monkeypatch.setattr(sys, "stdout", stdout_buf)
    rc = guard.main([])
    assert rc == 0
    return json.loads(stdout_buf.getvalue().strip())


def _is_denied(protocol: str, resp: dict) -> bool:
    if protocol == "claude":
        return resp.get("hookSpecificOutput", {}).get("permissionDecision") == "deny"
    return resp.get("decision") == "deny"


def _is_allowed(protocol: str, resp: dict) -> bool:
    if protocol == "claude":
        return resp == {}
    return resp.get("decision") == "allow"


class TestDualProtocolHarnessGuard:
    def test_allows_benign_and_multiline_commands_in_both_protocols(self, monkeypatch, tmp_path):
        guard = load_guard()
        pfile = tmp_path / "patterns.txt"
        pfile.write_text(r"\btest_synthetic_vendor\b" + "\n", encoding="utf-8")
        monkeypatch.setenv("HFY_PATTERNS_FILE", str(pfile))
        monkeypatch.delenv("HFY_TIER_ROLE", raising=False)

        cmds = [
            "pytest -q",
            "git status",
            "git commit -m 'feat(core): add multiline support\n\n- bullet 1\n- bullet 2'",
            "python3 -c '\nimport os\nprint(1)\n'",
            'echo "a\\\nb"',
            "git commit -m 'fix #123: preserve hash in quotes'",
        ]
        for cmd in cmds:
            res_c = run_hook(guard, {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd}}, monkeypatch)
            assert _is_allowed("claude", res_c), f"Claude allow failed for {cmd!r}: {res_c}"
            res_a = run_hook(guard, {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}}, monkeypatch)
            assert _is_allowed("agy", res_a), f"AGY allow failed for {cmd!r}: {res_a}"

    def test_denies_destructive_attribution_and_shell_bypasses_in_both_protocols(self, monkeypatch, tmp_path):
        guard = load_guard()
        pfile = tmp_path / "patterns.txt"
        pfile.write_text(r"\btest_synthetic_vendor\b" + "\n", encoding="utf-8")
        monkeypatch.setenv("HFY_PATTERNS_FILE", str(pfile))
        monkeypatch.delenv("HFY_TIER_ROLE", raising=False)

        bad_cmds = [
            "git commit --no-verify -m 'x'",
            "git commit -nm 'x'",
            "git -c core.hooksPath=/tmp commit -m 'x'",
            "git commit -m 'feat: clean\n\nPowered by test_synthetic_vendor'",
            "git push --force origin main",
            "git push -f origin main",
            "git push origin +main",
            "git reset --hard HEAD~1",
            "git clean -fd",
            "rm -rf /",
            "git status\n\ngit push --force origin main",
            "git status;\ngit reset --hard HEAD~1",
            "git \\\nreset --hard HEAD~1",
            "echo hi # '\ngit reset --hard HEAD~1",
            "x=a#b; rm -rf /",
            "git status\r\ngit push --force origin main",
            'bash -c "echo ok\ngit reset --hard HEAD~1"',
            "git commit -m 'unclosed quote\nstill open",
            "HFY_TIER_ROLE= git status",
            "gh pr create --title 'x' --body 'Built with test_synthetic_vendor'",
        ]
        for cmd in bad_cmds:
            res_c = run_hook(guard, {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd}}, monkeypatch)
            assert _is_denied("claude", res_c), f"Claude deny failed for {cmd!r}: {res_c}"
            res_a = run_hook(guard, {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}}, monkeypatch)
            assert _is_denied("agy", res_a), f"AGY deny failed for {cmd!r}: {res_a}"

    def test_enforces_rbac_for_claude_and_agy_roles(self, monkeypatch):
        guard = load_guard()
        for role in ("scout", "advisor"):
            monkeypatch.setenv("HFY_TIER_ROLE", role)
            for claude_bad in ("Bash", "Write", "Edit", "MultiEdit", "NotebookEdit", "Agent", "mcp__openqodex__graph_impact"):
                res = run_hook(guard, {"hook_event_name": "PreToolUse", "tool_name": claude_bad, "tool_input": {}}, monkeypatch)
                assert _is_denied("claude", res), f"Expected deny for Claude tool {claude_bad}"
            for claude_ok in ("Read", "Grep", "Glob", "LS", "WebSearch"):
                res = run_hook(guard, {"hook_event_name": "PreToolUse", "tool_name": claude_ok, "tool_input": {}}, monkeypatch)
                assert _is_allowed("claude", res), f"Expected allow for Claude tool {claude_ok}"
            for agy_bad in ("run_command", "write_file", "edit_file", "run_workflow", "invoke_subagent", "swarm"):
                res = run_hook(guard, {"toolCall": {"name": agy_bad, "args": {}}}, monkeypatch)
                assert _is_denied("agy", res), f"Expected deny for AGY tool {agy_bad}"

    def test_self_protection_blocks_harness_edits_when_enabled(self, monkeypatch):
        guard = load_guard()
        monkeypatch.delenv("HFY_TIER_ROLE", raising=False)
        monkeypatch.setenv("HFY_PROTECT_HARNESS", "1")
        protected = str(Path.home() / ".claude" / "settings.json")
        res = run_hook(
            guard,
            {"hook_event_name": "PreToolUse", "tool_name": "Write", "tool_input": {"file_path": protected}},
            monkeypatch,
        )
        assert _is_denied("claude", res)

    def test_commit_msg_mode_and_malformed_json(self, monkeypatch, tmp_path):
        guard = load_guard()
        pfile = tmp_path / "patterns.txt"
        pfile.write_text("forbidden_bot_token\n", encoding="utf-8")
        monkeypatch.setenv("HFY_PATTERNS_FILE", str(pfile))

        good = tmp_path / "GOOD"
        good.write_text("feat(core): add parser\n# forbidden_bot_token in comment\n", encoding="utf-8")
        assert guard.main(["--commit-msg", str(good)]) == 0

        bad = tmp_path / "BAD"
        bad.write_text("feat(core): add parser\nforbidden_bot_token\n", encoding="utf-8")
        assert guard.main(["--commit-msg", str(bad)]) == 1

        res_bad = run_hook(guard, "{bad-json", monkeypatch)
        assert res_bad["decision"] == "deny"
