"""TDD tests for Sprint 0 Slice C (Workstream 0.1):
- Grok Build (TUI + Desktop App, --target cursor alias)
- GitHub Copilot (user + repo .github/hooks/, toolArgs dict/string/malformed)
- OpenAI Codex CLI native PreToolUse hooks (exit 2 + stderr)
- T3 Code graduation to stable (5-CLI status --json, SHA-256 drift detection, mcp-check)
- Self-protection for .grok, .cursor, .copilot, and .github/hooks/agent-harness-guard.json
- Idempotent install/uninstall preserving user hooks + fail-closed wrapper when python3 is absent
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent.parent.parent
GUARD_PATH = TESTS_DIR.parent / "global-harness-guard.py"
PATTERNS_PATH = REPO_ROOT / "core" / "harness" / "forbidden_attribution_patterns.txt"


def _run_guard(payload: dict | str, extra_args: list[str] | None = None, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    env = os.environ.copy()
    env["HFY_PATTERNS_FILE"] = str(PATTERNS_PATH)
    env.pop("HFY_TIER_ROLE", None)
    env.pop("HFY_ALLOW_HARNESS_EDIT", None)
    env.pop("HFY_POLICY_FILE", None)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, str(GUARD_PATH), *(extra_args or [])],
        input=raw,
        text=True,
        capture_output=True,
        env=env,
        timeout=10,
    )


class TestNewProtocolNormalizersAndExitCodes:
    def test_grok_tui_and_desktop_allow_deny_and_exit_2(self):
        # Grok TUI PascalCase PreToolUse
        tui_ok = {"hookEventName": "PreToolUse", "toolName": "Bash", "toolInput": {"command": "git status"}}
        p_ok = _run_guard(tui_ok, ["--protocol", "grok"])
        assert p_ok.returncode == 0
        assert json.loads(p_ok.stdout.strip())["decision"] == "allow"

        tui_bad = {"hookEventName": "PreToolUse", "toolName": "Bash", "toolInput": {"command": "git reset --hard HEAD~1"}}
        p_bad = _run_guard(tui_bad, ["--protocol", "grok"])
        assert p_bad.returncode == 2
        assert json.loads(p_bad.stdout.strip())["decision"] == "deny"
        assert p_bad.stderr.strip()

        # Grok Desktop App camelCase beforeShellExecution (top-level command, no toolName)
        desk_bad = {"hookEventName": "beforeShellExecution", "command": "rm -rf /"}
        p_desk = _run_guard(desk_bad, ["--protocol", "grok"])
        assert p_desk.returncode == 2
        assert json.loads(p_desk.stdout.strip())["decision"] == "deny"

        # Malformed JSON & empty stdin fail closed with exit 2
        assert _run_guard("{bad-json", ["--protocol", "grok"]).returncode == 2
        assert _run_guard("", ["--protocol", "grok"]).returncode == 2

    def test_codex_native_pre_tool_use_exit_2_and_stderr(self):
        ok_payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "git status"}}
        p_ok = _run_guard(ok_payload, ["--protocol", "codex"])
        assert p_ok.returncode == 0

        bad_payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "git push --force origin main"}}
        p_bad = _run_guard(bad_payload, ["--protocol", "codex"])
        assert p_bad.returncode == 2
        assert "blocked" in p_bad.stderr.lower() or "force" in p_bad.stderr.lower()

        assert _run_guard("{bad", ["--protocol", "codex"]).returncode == 2

    def test_copilot_pre_tool_use_toolargs_dict_string_and_malformed(self):
        # toolArgs as dict
        ok_dict = {"toolName": "bash", "toolArgs": {"command": "pytest -q"}, "sessionId": "s1", "workingDirectory": "/tmp"}
        p_ok = _run_guard(ok_dict, ["--protocol", "copilot"])
        assert p_ok.returncode == 0
        assert json.loads(p_ok.stdout.strip())["permissionDecision"] == "allow"

        # toolArgs as JSON string (Copilot real wire format)
        bad_str = {"toolName": "bash", "toolArgs": json.dumps({"command": "git commit --no-verify -m 'x'"}), "sessionId": "s1", "workingDirectory": "/tmp"}
        p_bad = _run_guard(bad_str, ["--protocol", "copilot"])
        assert p_bad.returncode == 0
        out_bad = json.loads(p_bad.stdout.strip())
        assert out_bad["permissionDecision"] == "deny"
        assert out_bad.get("permissionDecisionReason")

        # Malformed JSON string or non-object JSON in toolArgs must fail closed
        for bad_args in ("{not-json", "[]", "null", json.dumps("double-encoded")):
            p_m = _run_guard({"toolName": "bash", "toolArgs": bad_args, "sessionId": "s1"}, ["--protocol", "copilot"])
            out_m = json.loads(p_m.stdout.strip())
            assert out_m["permissionDecision"] == "deny", f"Expected deny for toolArgs={bad_args!r}"

        # Malformed root JSON fails closed with exit 2
        assert _run_guard("{bad", ["--protocol", "copilot"]).returncode == 2


class TestNewTargetSelfProtection:
    def test_blocks_writes_to_grok_cursor_copilot_and_repo_github_hooks(self, tmp_path):
        fake_home = tmp_path / "home"
        fake_home.mkdir()
        repo_dir = tmp_path / "proj"
        (repo_dir / ".github" / "hooks").mkdir(parents=True)
        env = {"HOME": str(fake_home)}

        targets = [
            fake_home / ".grok" / "hooks" / "agent-harness-guard.json",
            fake_home / ".cursor" / "hooks.json",
            fake_home / ".copilot" / "hooks" / "agent-harness-guard.json",
            fake_home / ".codex" / ".harness-manifest.json",
            repo_dir / ".github" / "hooks" / "agent-harness-guard.json",
        ]
        for t in targets:
            # Write tool blocked
            p_w = _run_guard(
                {"tool_name": "Write", "tool_input": {"file_path": str(t)}, "cwd": str(repo_dir)},
                ["--protocol", "claude"],
                env_extra=env,
            )
            assert json.loads(p_w.stdout.strip())["hookSpecificOutput"]["permissionDecision"] == "deny", f"Write not blocked for {t}"

            # Shell tee / redirect blocked
            p_sh = _run_guard(
                {"tool_name": "Bash", "tool_input": {"command": f"echo '{{}}' | tee {t}"}, "cwd": str(repo_dir)},
                ["--protocol", "claude"],
                env_extra=env,
            )
            assert json.loads(p_sh.stdout.strip())["hookSpecificOutput"]["permissionDecision"] == "deny", f"tee not blocked for {t}"


class TestMultiTargetInstallVerifyAndT3Code:
    def test_grok_build_cursor_alias_copilot_codex_install_idempotency_and_uninstall(self, tmp_path):
        fake_home = tmp_path / "home"
        fake_home.mkdir()
        # Pre-populate user hooks in ~/.cursor/hooks.json and ~/.codex/hooks.json
        (fake_home / ".cursor").mkdir()
        (fake_home / ".cursor" / "hooks.json").write_text(
            json.dumps({"version": 1, "hooks": {"preToolUse": [{"command": "echo user-cursor-hook"}]}}),
            encoding="utf-8",
        )
        (fake_home / ".codex").mkdir()
        (fake_home / ".codex" / "hooks.json").write_text(
            json.dumps({"hooks": {"PreToolUse": [{"matcher": "Write", "hooks": [{"type": "command", "command": "echo user-codex-hook"}]}]}}),
            encoding="utf-8",
        )
        env = {"HOME": str(fake_home), "PATH": os.environ.get("PATH", "/usr/bin:/bin")}

        # Install using --target cursor (alias for grok-build), copilot, codex, t3code twice (idempotent)
        for _ in range(2):
            res = subprocess.run(
                ["bash", str(REPO_ROOT / "install.sh"), "--target", "cursor,copilot,codex,t3code"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            assert "/hooks" in res.stdout or "/hooks" in res.stderr

        # Verify Grok TUI + Desktop hooks exist with failClosed: true
        tui_hooks = json.loads((fake_home / ".grok" / "hooks" / "agent-harness-guard.json").read_text(encoding="utf-8"))
        assert tui_hooks["hooks"]["PreToolUse"][0]["failClosed"] is True
        desk_hooks = json.loads((fake_home / ".cursor" / "hooks.json").read_text(encoding="utf-8"))
        assert desk_hooks["version"] == 1
        assert len(desk_hooks["hooks"]["preToolUse"]) == 2  # managed + user-cursor-hook

        # Verify Copilot hooks exist with version: 1, bash key, failClosed: true
        cop_hooks = json.loads((fake_home / ".copilot" / "hooks" / "agent-harness-guard.json").read_text(encoding="utf-8"))
        assert cop_hooks["version"] == 1
        assert cop_hooks["hooks"]["preToolUse"][0]["failClosed"] is True
        assert "bash" in cop_hooks["hooks"]["preToolUse"][0]

        # Verify Codex native PreToolUse hooks.json exists alongside user hook
        codex_hooks = json.loads((fake_home / ".codex" / "hooks.json").read_text(encoding="utf-8"))
        assert len(codex_hooks["hooks"]["PreToolUse"]) == 2  # managed + user-codex-hook

        # Verify wrapper exits 2 when python3 is absent from PATH
        codex_cmd = codex_hooks["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        p_nopy = subprocess.run(
            ["/bin/sh", "-c", codex_cmd],
            input=json.dumps({"tool_name": "Bash", "tool_input": {"command": "git status"}}),
            env={"HOME": str(fake_home), "PATH": "/nonexistent"},
            text=True,
            capture_output=True,
        )
        assert p_nopy.returncode == 2

        # Run verify-machine.sh --target auto --skip-tests --skip-live
        v_res = subprocess.run(
            ["bash", str(REPO_ROOT / "verify-machine.sh"), "--target", "auto", "--skip-tests", "--skip-live"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        for target_name in ("grok-build", "copilot", "codex", "t3code"):
            assert f"Fail-closed probe PASSED for {target_name}." in v_res.stdout

        # T3 Code graduation: experimental == false, status --json valid, detects drift after tamper
        t3_cfg = json.loads((fake_home / ".t3code" / "t3code-harness.json").read_text(encoding="utf-8"))
        assert t3_cfg["experimental"] is False
        assert t3_cfg["stability"] == "stable"
        assert set(t3_cfg["supportedProviders"]) >= {"claude-code", "codex", "opencode", "antigravity", "grok-build"}

        t3_bridge = fake_home / ".t3code" / "scripts" / "t3code-bridge.sh"
        st_ok = subprocess.run(["bash", str(t3_bridge), "status", "--json"], env=env, capture_output=True, text=True, check=True)
        st_data = json.loads(st_ok.stdout)
        assert st_data["schemaVersion"] == 1
        assert st_data["driftDetected"] is False

        # Tamper with codex guard -> t3code-bridge status --json must detect drift and exit non-zero
        (fake_home / ".codex" / "scripts" / "global-harness-guard.py").write_text("# tampered\n", encoding="utf-8")
        st_drift = subprocess.run(["bash", str(t3_bridge), "status", "--json"], env=env, capture_output=True, text=True)
        assert st_drift.returncode != 0
        assert json.loads(st_drift.stdout)["driftDetected"] is True

        # Missing manifest on an armed provider must fail closed as unverified (exit 1)
        (fake_home / ".copilot" / ".harness-manifest.json").unlink()
        st_unver = subprocess.run(["bash", str(t3_bridge), "status", "--json"], env=env, capture_output=True, text=True)
        assert st_unver.returncode == 1
        unver_data = json.loads(st_unver.stdout)
        assert unver_data["driftDetected"] is True
        assert unver_data["providers"]["copilot"]["status"] == "unverified"
        # Restore copilot manifest so uninstall cleans up cleanly
        subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "copilot"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )

        # Uninstall all 4 targets twice (idempotent) and confirm user hooks preserved
        for _ in range(2):
            subprocess.run(
                ["bash", str(REPO_ROOT / "install.sh"), "--target", "cursor,copilot,codex,t3code", "--uninstall"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
        desk_after = json.loads((fake_home / ".cursor" / "hooks.json").read_text(encoding="utf-8"))
        assert desk_after["hooks"]["preToolUse"] == [{"command": "echo user-cursor-hook"}]
        codex_after = json.loads((fake_home / ".codex" / "hooks.json").read_text(encoding="utf-8"))
        assert len(codex_after["hooks"]["PreToolUse"]) == 1
        assert codex_after["hooks"]["PreToolUse"][0]["matcher"] == "Write"

    def test_setup_project_copilot_syncs_instructions_and_portable_hooks(self, tmp_path):
        proj = tmp_path / "demo-repo"
        proj.mkdir()
        subprocess.run(
            ["bash", str(REPO_ROOT / "core" / "templates" / "setup-project.sh"), "--target", "copilot", str(proj)],
            capture_output=True,
            text=True,
            check=True,
        )
        assert (proj / "AGENTS.md").is_file()
        assert (proj / ".github" / "copilot-instructions.md").is_file()
        hook_file = proj / ".github" / "hooks" / "agent-harness-guard.json"
        assert hook_file.is_file()
        raw = hook_file.read_text(encoding="utf-8")
        assert "/Users/" not in raw
        cfg = json.loads(raw)
        assert cfg["version"] == 1
        assert cfg["hooks"]["preToolUse"][0]["failClosed"] is True
        assert "bash" in cfg["hooks"]["preToolUse"][0]
