"""Unified TDD tests for dual-protocol openqodex-push-gate.py (Claude Code + Antigravity)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

PUSH_GATE = Path(__file__).resolve().parent.parent / "openqodex-push-gate.py"


def run_gate(payload: dict | str, env_overrides: dict | None = None) -> dict:
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    env = {**os.environ, **(env_overrides or {})}
    proc = subprocess.run(
        [sys.executable, str(PUSH_GATE)],
        input=raw,
        text=True,
        capture_output=True,
        env=env,
        timeout=15,
        check=True,
    )
    return json.loads(proc.stdout.strip())


class TestDualProtocolPushGate:
    def test_claude_and_agy_allow_benign_and_multiline_non_push(self):
        for cmd in ["git status", "pytest -q", "python3 -c '\nimport sys\nprint(1)\n'"]:
            r_c = run_gate({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": "/tmp"})
            assert r_c == {}
            r_a = run_gate({"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}, "workspacePaths": ["/tmp"]})
            assert r_a["decision"] == "allow"
            r_o = run_gate({"protocol": "opencode", "hook": "tool.execute.before", "tool": "bash", "args": {"command": cmd}, "cwd": "/tmp"})
            assert r_o["decision"] == "allow"

    def test_blocks_spoofed_openqodex_skip_in_both_protocols(self):
        r_c = run_gate(
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "OPENQODEX_SKIP=1 git push origin main"},
                "cwd": "/tmp",
            }
        )
        assert r_c["hookSpecificOutput"]["permissionDecision"] == "deny"

        r_a = run_gate(
            {
                "toolCall": {"name": "run_command", "args": {"CommandLine": "OPENQODEX_SKIP=1 git push origin main"}},
                "workspacePaths": ["/tmp"],
            }
        )
        assert r_a["decision"] == "deny"

        r_o = run_gate(
            {
                "protocol": "opencode",
                "hook": "tool.execute.before",
                "tool": "bash",
                "args": {"command": "OPENQODEX_SKIP=1 git push origin main"},
                "cwd": "/tmp",
            }
        )
        assert r_o["decision"] == "deny"

    def test_detects_push_across_multiline_comments_continuations_and_midword_hash(self, tmp_path):
        fake_oq = tmp_path / "fake_oq"
        fake_oq.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "_ = json.load(sys.stdin)\n"
            'print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": "OpenQodex has not reviewed this change."}}))\n',
            encoding="utf-8",
        )
        fake_oq.chmod(0o755)
        env = {"OPENQODEX_BIN": str(fake_oq)}

        for cmd in [
            "git push origin main",
            "git status\n\ngit push origin main",
            "echo hi # '\ngit push origin main",
            "git \\\npush origin main",
            "x=a#b; git push origin main",
            "git status\r\ngit push origin main",
            'bash -c "echo ok\ngit push origin main"',
        ]:
            r_c = run_gate(
                {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": str(tmp_path)},
                env_overrides=env,
            )
            assert r_c["hookSpecificOutput"]["permissionDecision"] == "ask", f"Claude failed on {cmd!r}: {r_c}"

            r_a = run_gate(
                {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}, "workspacePaths": [str(tmp_path)]},
                env_overrides=env,
            )
            assert r_a["decision"] == "ask", f"AGY failed on {cmd!r}: {r_a}"
