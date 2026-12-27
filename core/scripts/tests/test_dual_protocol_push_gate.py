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

    def test_target_configs_wire_mcp_push_gate(self):
        repo_root = Path(__file__).resolve().parents[3]
        for rel in [
            "targets/antigravity/hooks.json",
            "packages/fail-closed-agent-guard/references/antigravity-hooks.json",
        ]:
            cfg = json.loads((repo_root / rel).read_text(encoding="utf-8"))
            matcher = cfg["openqodex-push-gate"]["PreToolUse"][0]["matcher"]
            assert "run_command" in matcher and "call_mcp_tool" in matcher, f"{rel}: {matcher}"

        claude_cfg = json.loads((repo_root / "targets/claude-code/settings.base.json").read_text(encoding="utf-8"))
        claude_matcher = claude_cfg["hooks"]["PreToolUse"][1]["matcher"]
        assert "Bash" in claude_matcher and "ctx_execute" in claude_matcher and "ctx_batch" in claude_matcher, claude_matcher

        opencode_ts = (repo_root / "targets/opencode/plugins/global-harness-guard.ts").read_text(encoding="utf-8")
        assert "ctx_execute" in opencode_ts and "ctx_batch" in opencode_ts

    def test_blocks_mcp_ctx_execute_and_ctx_batch_across_protocols(self, tmp_path):
        fake_bin = tmp_path / "bin"
        fake_bin.mkdir()
        fake_oq = fake_bin / "openqodex"
        fake_oq.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "_ = json.load(sys.stdin)\n"
            "print(json.dumps({\"hookSpecificOutput\": {\"hookEventName\": \"PreToolUse\", \"additionalContext\": \"OpenQodex has not reviewed this change.\"}}))\n",
            encoding="utf-8",
        )
        fake_oq.chmod(0o755)
        env = {"OPENQODEX_BIN": str(fake_oq)}

        # Antigravity call_mcp_tool ctx_execute & ctx_batch
        r_agy_exec = run_gate(
            {
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "context-mode_context-mode",
                        "ToolName": "ctx_execute",
                        "Arguments": {"language": "shell", "code": "git push origin main"},
                    },
                },
                "workspacePaths": [str(tmp_path)],
            },
            env_overrides=env,
        )
        assert r_agy_exec["decision"] == "ask", r_agy_exec

        r_agy_batch = run_gate(
            {
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "context-mode_context-mode",
                        "ToolName": "ctx_batch",
                        "Arguments": {"commands": [{"command": "git status"}, {"command": "git push origin main"}]},
                    },
                },
                "workspacePaths": [str(tmp_path)],
            },
            env_overrides=env,
        )
        assert r_agy_batch["decision"] == "ask", r_agy_batch

        r_agy_spoof = run_gate(
            {
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "context-mode_context-mode",
                        "ToolName": "ctx_execute",
                        "Arguments": {"language": "bash", "code": "OPENQODEX_SKIP=1 git push origin main"},
                    },
                },
                "workspacePaths": [str(tmp_path)],
            },
            env_overrides=env,
        )
        assert r_agy_spoof["decision"] == "deny", r_agy_spoof

        # Claude Code MCP ctx_execute & ctx_batch
        r_claude_exec = run_gate(
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "mcp__plugin_context-mode_context-mode__ctx_execute",
                "tool_input": {"language": "shell", "code": "git push origin main"},
                "cwd": str(tmp_path),
            },
            env_overrides=env,
        )
        assert r_claude_exec["hookSpecificOutput"]["permissionDecision"] == "ask", r_claude_exec

        r_claude_batch = run_gate(
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "mcp__plugin_context-mode_context-mode__ctx_batch",
                "tool_input": {"commands": [{"command": "git push origin main"}]},
                "cwd": str(tmp_path),
            },
            env_overrides=env,
        )
        assert r_claude_batch["hookSpecificOutput"]["permissionDecision"] == "ask", r_claude_batch

        # OpenCode MCP ctx_execute
        r_oc_exec = run_gate(
            {
                "protocol": "opencode",
                "hook": "tool.execute.before",
                "tool": "context-mode_ctx_execute",
                "args": {"language": "shell", "code": "git push origin main"},
                "cwd": str(tmp_path),
            },
            env_overrides=env,
        )
        assert r_oc_exec["decision"] == "ask", r_oc_exec

        # Benign MCP call remains allowed
        r_ok = run_gate(
            {
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "context-mode_context-mode",
                        "ToolName": "ctx_execute",
                        "Arguments": {"language": "shell", "code": "git status"},
                    },
                },
                "workspacePaths": [str(tmp_path)],
            },
            env_overrides=env,
        )
        assert r_ok["decision"] == "allow", r_ok

    def test_env_chdir_cd_flags_and_bundled_env_spoof(self, tmp_path):
        other_repo = tmp_path / "other-repo"
        other_repo.mkdir()
        seen_cwd_file = tmp_path / "seen_cwd.txt"
        fake_oq = tmp_path / "fake_oq_cwd"
        fake_oq.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "payload = json.load(sys.stdin)\n"
            f"open({str(seen_cwd_file)!r}, 'w', encoding='utf-8').write(payload.get('cwd', ''))\n"
            'print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": "OpenQodex has not reviewed this change."}}))\n',
            encoding="utf-8",
        )
        fake_oq.chmod(0o755)
        env = {"OPENQODEX_BIN": str(fake_oq)}

        for cmd in [
            f"env -C {other_repo} git push origin main",
            f"env -C{other_repo} git push origin main",
            f"env --chdir={other_repo} git push origin main",
            f"cd -P {other_repo} && git push origin main",
            f"cd -- {other_repo} && git push origin main",
        ]:
            seen_cwd_file.unlink(missing_ok=True)
            res = run_gate(
                {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}, "workspacePaths": [str(tmp_path)]},
                env_overrides=env,
            )
            assert res["decision"] == "ask", f"Expected ask for {cmd!r}, got {res}"
            assert seen_cwd_file.read_text(encoding="utf-8") == str(other_repo), (
                f"Wrong cwd for {cmd!r}: {seen_cwd_file.read_text(encoding='utf-8')}"
            )

        for spoof_cmd in [
            "env -uOPENQODEX_SKIP git push origin main",
            "env --unset=OPENQODEX_SKIP git push origin main",
            "env -S 'OPENQODEX_SKIP=1 git push origin main'",
        ]:
            res = run_gate(
                {"toolCall": {"name": "run_command", "args": {"CommandLine": spoof_cmd}}, "workspacePaths": [str(tmp_path)]},
                env_overrides=env,
            )
            assert res["decision"] == "deny", f"Expected deny for {spoof_cmd!r}, got {res}"
