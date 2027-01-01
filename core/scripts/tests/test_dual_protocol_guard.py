"""Unified TDD tests for multi-protocol global-harness-guard.py (Claude Code, Antigravity, OpenCode, CLI)."""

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


class TestMultiProtocolHarnessGuard:
    def test_allows_benign_and_multiline_commands_across_all_protocols(self, monkeypatch, tmp_path):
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
            res_o = run_hook(guard, {"protocol": "opencode", "hook": "tool.execute.before", "tool": "bash", "args": {"command": cmd}}, monkeypatch)
            assert _is_allowed("opencode", res_o), f"OpenCode allow failed for {cmd!r}: {res_o}"
            assert guard.main(["--check-cmd", cmd]) == 0

    def test_denies_destructive_attribution_and_shell_bypasses_across_all_protocols(self, monkeypatch, tmp_path):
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
            "git push -d origin feature",
            "git push origin :feature",
            "git push origin +main",
            "git commit -C HEAD",
            "git commit --reuse-message=HEAD",
            "git commit -c HEAD",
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
            "eval 'git reset --hard'",
        ]
        for cmd in bad_cmds:
            res_c = run_hook(guard, {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd}}, monkeypatch)
            assert _is_denied("claude", res_c), f"Claude deny failed for {cmd!r}: {res_c}"
            res_a = run_hook(guard, {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}}, monkeypatch)
            assert _is_denied("agy", res_a), f"AGY deny failed for {cmd!r}: {res_a}"
            res_o = run_hook(guard, {"protocol": "opencode", "hook": "tool.execute.before", "tool": "bash", "args": {"command": cmd}}, monkeypatch)
            assert _is_denied("opencode", res_o), f"OpenCode deny failed for {cmd!r}: {res_o}"
            assert isinstance(res_o.get("reason"), str) and res_o["reason"].strip()
            assert guard.main(["--check-cmd", cmd]) == 1

        bad_tpl = tmp_path / "bad_tpl.txt"
        bad_tpl.write_text("feat: x\nBuilt by test_synthetic_vendor\n", encoding="utf-8")
        good_tpl = tmp_path / "good_tpl.txt"
        good_tpl.write_text("feat: clean template\n", encoding="utf-8")
        assert guard.main(["--check-cmd", f"git commit -t {bad_tpl}"]) == 1
        assert guard.main(["--check-cmd", f"git commit --template={bad_tpl}"]) == 1
        assert guard.main(["--check-cmd", f"git commit -t {good_tpl}"]) == 0

    def test_enforces_rbac_for_claude_agy_and_opencode_roles(self, monkeypatch):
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
            for oc_bad in ("bash", "write", "edit", "patch"):
                res = run_hook(guard, {"protocol": "opencode", "tool": oc_bad, "args": {}}, monkeypatch)
                assert _is_denied("opencode", res), f"Expected deny for OpenCode tool {oc_bad}"
            for oc_ok in ("read", "grep", "glob", "list"):
                res = run_hook(guard, {"protocol": "opencode", "tool": oc_ok, "args": {}}, monkeypatch)
                assert _is_allowed("opencode", res), f"Expected allow for OpenCode tool {oc_ok}"

    def test_secret_file_protection_blocks_sensitive_paths_and_allows_examples(self, monkeypatch, tmp_path):
        guard = load_guard()
        pfile = tmp_path / "patterns.txt"
        pfile.write_text("dummy_pattern\n", encoding="utf-8")
        monkeypatch.setenv("HFY_PATTERNS_FILE", str(pfile))
        monkeypatch.delenv("HFY_TIER_ROLE", raising=False)

        for secret in (str(tmp_path / ".env"), str(Path.home() / ".ssh" / "id_rsa"), str(Path.home() / ".aws" / "credentials")):
            res = run_hook(guard, {"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": secret}}, monkeypatch)
            assert _is_denied("claude", res), f"Expected secret read deny for {secret}"
            res_sh = run_hook(guard, {"protocol": "opencode", "tool": "bash", "args": {"command": f"cat {secret}"}}, monkeypatch)
            assert _is_denied("opencode", res_sh), f"Expected secret shell read deny for {secret}"

        res_ok = run_hook(guard, {"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": str(tmp_path / ".env.example")}}, monkeypatch)
        assert _is_allowed("claude", res_ok)

    def test_self_protection_blocks_harness_edits_across_all_five_roots(self, monkeypatch, tmp_path):
        guard = load_guard()
        pfile = tmp_path / "patterns.txt"
        pfile.write_text("dummy_pattern\n", encoding="utf-8")
        monkeypatch.setenv("HFY_PATTERNS_FILE", str(pfile))
        monkeypatch.delenv("HFY_TIER_ROLE", raising=False)
        monkeypatch.delenv("HFY_ALLOW_HARNESS_EDIT", raising=False)
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
        monkeypatch.delenv("CODEX_HOME", raising=False)
        monkeypatch.delenv("T3CODE_HOME", raising=False)

        home = Path.home()
        protected_targets = [
            home / ".claude" / "settings.json",
            home / ".gemini" / "config" / "hooks.json",
            home / ".codex" / "config.toml",
            home / ".config" / "opencode" / "opencode.json",
            home / ".config" / "opencode" / "plugins" / "global-harness-guard.ts",
            home / ".t3code" / "t3code-harness.json",
        ]
        for target in protected_targets:
            res = run_hook(
                guard,
                {"hook_event_name": "PreToolUse", "tool_name": "Write", "tool_input": {"file_path": str(target)}},
                monkeypatch,
            )
            assert _is_denied("claude", res), f"Expected write deny for {target}"
            res_rm = run_hook(
                guard,
                {"protocol": "opencode", "tool": "bash", "args": {"command": f"rm -f {target}"}},
                monkeypatch,
            )
            assert _is_denied("opencode", res_rm), f"Expected rm deny for {target}"
            res_redir = run_hook(
                guard,
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"echo broken > {target}"}}},
                monkeypatch,
            )
            assert _is_denied("agy", res_redir), f"Expected redirect deny for {target}"

    def test_fails_closed_when_patterns_missing_or_json_malformed(self, monkeypatch, tmp_path):
        guard = load_guard()
        monkeypatch.delenv("HFY_TIER_ROLE", raising=False)
        monkeypatch.setenv("HFY_PATTERNS_FILE", str(tmp_path / "nonexistent-patterns.txt"))

        res_missing = run_hook(
            guard,
            {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "git status"}},
            monkeypatch,
        )
        assert _is_denied("claude", res_missing)

        res_bad = run_hook(guard, "{bad-json", monkeypatch)
        assert res_bad["decision"] == "deny"

        res_unknown = run_hook(guard, {"unexpected": "shape"}, monkeypatch)
        assert res_unknown["decision"] == "deny"

    def test_commit_msg_mode(self, monkeypatch, tmp_path):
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

    def test_wrappers_commit_file_and_gh_body_file_coverage(self, monkeypatch, tmp_path):
        guard = load_guard()
        pfile = tmp_path / "patterns.txt"
        pfile.write_text(r"\btest_synthetic_vendor\b" + "\n", encoding="utf-8")
        monkeypatch.setenv("HFY_PATTERNS_FILE", str(pfile))
        monkeypatch.delenv("HFY_TIER_ROLE", raising=False)

        msg_bad = tmp_path / "msg_bad.txt"
        msg_bad.write_text("feat: x\nGenerated by test_synthetic_vendor\n", encoding="utf-8")
        msg_ok = tmp_path / "msg_ok.txt"
        msg_ok.write_text("feat: clean message\n", encoding="utf-8")

        assert guard.main(["--check-cmd", f"git commit -F {msg_bad}"]) == 1
        assert guard.main(["--check-cmd", f"git commit --file={msg_bad}"]) == 1
        assert guard.main(["--check-cmd", "git commit -F -"]) == 1
        assert guard.main(["--check-cmd", f"git commit -F {msg_ok}"]) == 0
        assert guard.main(["--check-cmd", f"gh pr create --title x --body-file {msg_bad}"]) == 1
        assert guard.main(["--check-cmd", f"gh pr create --title x --body-file={msg_ok}"]) == 0
        assert guard.main(["--check-cmd", "sudo git reset --hard HEAD~1"]) == 1
        assert guard.main(["--check-cmd", "timeout 10 git push --force origin main"]) == 1
        assert guard.main(["--check-cmd", "env -i git status"]) == 1
        assert guard.main(["--check-cmd", "env -u HFY_TIER_ROLE git status"]) == 1
        assert guard.main(["--check-cmd", 'python3 -c "open(\'settings.json\', \'w\')"']) == 1
        assert guard.main(["--check-cmd", 'python3.12 -c "open(\'settings.json\', \'w\')"']) == 1
        assert guard.main(["--check-cmd", "git commit -m 'bad $(whoami)'"]) == 1

    def test_hardened_parser_wrappers_mcp_shell_and_relative_cwd(self, monkeypatch, tmp_path):
        guard = load_guard()
        pfile = tmp_path / "patterns.txt"
        pfile.write_text(r"\btest_synthetic_vendor\b" + "\n", encoding="utf-8")
        monkeypatch.setenv("HFY_PATTERNS_FILE", str(pfile))
        monkeypatch.delenv("HFY_TIER_ROLE", raising=False)

        for cmd in [
            "(git push --force origin main)",
            "{ git reset --hard HEAD~1; }",
            "if true; then git push --force origin main; fi",
            "env -S 'git push --force origin main'",
            "env -S '-i git status'",
            "env -S '-u HFY_TIER_ROLE git status'",
            "env --unset=HFY_TIER_ROLE git status",
            "env -uHFY_TIER_ROLE git status",
            "env -vuHFY_TIER_ROLE git status",
            "env -iuHFY_TIER_ROLE git status",
            "env - git status",
            "env -C ~/.aws cat config",
            "env -vC~/.gemini/config rm hooks.json",
            "env --chdir=~/.gemini/config rm hooks.json",
            "cd -P ~/.aws && cat config",
            "cd -- ~/.gemini/config && rm hooks.json",
            "perl -p -e \"open(F, '.env')\"",
            "ruby -p -e \"File.read('.env')\"",
            "cat ${HOME}/.ssh/id_rsa",
            "rm ${HOME}/.gemini/config/hooks.json",
            "nice -n -5 git reset --hard HEAD~1",
            "timeout -k 5 -s KILL 1.5 git reset --hard HEAD~1",
            "sudo --user=root git push --force origin main",
            "python3.12 -c \"open('.env').read()\"",
            "python3 -c\"open('.env').read()\"",
            "ruby -e\"File.read('.env')\"",
            "node -p\"require('fs').readFileSync('.env')\"",
            "node --eval \"require('fs').readFileSync('.env.local')\"",
            "perl -ne \"open(F, '.env')\"",
            "perl -pe \"open(F, '.env')\"",
            "node --print=\"require('fs').readFileSync('.env')\"",
            "php -r \"file_get_contents('.env');\"",
            "git commit -F '$HOMEX/msg.txt'",
            "dd of=~/.gemini/config/hooks.json if=/dev/null",
        ]:
            assert guard.main(["--check-cmd", cmd]) == 1, f"Expected deny for {cmd!r}"

        assert guard.main(["--check-cmd", 'git commit -m "fix (x): handle {braces} and do it cleanly"']) == 0

        # ctx_execute with language=shell routes through evaluate_command
        for shell_code in [
            "cat ~/.ssh/id_rsa",
            "echo x > ~/.gemini/config/settings.json",
            "rm ~/.gemini/config/scripts/global-harness-guard.py",
        ]:
            res = run_hook(
                guard,
                {
                    "toolCall": {
                        "name": "call_mcp_tool",
                        "args": {
                            "ServerName": "context-mode_context-mode",
                            "ToolName": "ctx_execute",
                            "Arguments": {"language": "shell", "code": shell_code},
                        },
                    }
                },
                monkeypatch,
            )
            assert _is_denied("agy", res), f"Expected deny for ctx_execute shell {shell_code!r}, got {res}"

        # ctx_batch dict entries and malformed entries fail closed
        for bad_batch in [
            [{"label": "reset", "command": "git reset --hard HEAD~1"}],
            [{"label": "missing-cmd"}],
        ]:
            res = run_hook(
                guard,
                {
                    "toolCall": {
                        "name": "call_mcp_tool",
                        "args": {
                            "ServerName": "context-mode_context-mode",
                            "ToolName": "ctx_batch",
                            "Arguments": {"commands": bad_batch, "queries": ["x"]},
                        },
                    }
                },
                monkeypatch,
            )
            assert _is_denied("agy", res), f"Expected deny for ctx_batch {bad_batch!r}, got {res}"

        # Relative -F resolution via workspacePaths / cd / git -C and strict $HOME var check
        ws = tmp_path / "ws"
        sub = ws / "sub"
        sub.mkdir(parents=True)
        (sub / "bad.txt").write_text("feat: test_synthetic_vendor\n", encoding="utf-8")
        (sub / "ok.txt").write_text("feat: clean\n", encoding="utf-8")

        for cmd in [
            "cd sub && git commit -F bad.txt",
            "git -C sub commit -F bad.txt",
            "cd $HOMEX && git commit -F ok.txt",
            "cd $HOME/$X && git commit -F ok.txt",
            "cd $UNKNOWN && cd sub && git commit -F ok.txt",
            "env -C $UNKNOWN sh -c 'git commit -F ok.txt'",
            "cd - && sh -c 'git commit -F ok.txt'",
        ]:
            res = run_hook(
                guard,
                {
                    "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}},
                    "workspacePaths": [str(ws)],
                },
                monkeypatch,
            )
            assert _is_denied("agy", res), f"Expected deny for {cmd!r}, got {res}"

        res_ok = run_hook(
            guard,
            {
                "toolCall": {"name": "run_command", "args": {"CommandLine": "git -C sub commit -F ok.txt"}},
                "workspacePaths": [str(ws)],
            },
            monkeypatch,
        )
        assert _is_allowed("agy", res_ok)


    def test_protects_review_bridges_and_config_files(self, monkeypatch):
        guard = load_guard()
        home = Path.home()
        monkeypatch.delenv("HFY_TIER_ROLE", raising=False)

        newly_protected = [
            ".gemini/config/scripts/openqodex-agy-review.py",
            ".gemini/config/scripts/hallmark-agy-review.py",
            ".gemini/config/scripts/modern-web-agy.py",
            ".gemini/config/mcp_config.json",
            ".gemini/config/config.json",
            ".gemini/config/rules/open_source_contributor.md",
            ".gemini/config/GEMINI.md",
            ".claude/scripts/hallmark-claude-review.py",
            ".claude/scripts/modern-web-bridge.py",
            ".claude/CLAUDE.md",
        ]
        for rel in newly_protected:
            path = str(home / rel)
            res_edit = run_hook(
                guard,
                {"toolCall": {"name": "edit_file", "args": {"Path": path}}},
                monkeypatch,
            )
            assert not _is_allowed("agy", res_edit), f"Expected non-allow for edit_file({rel}), got {res_edit}"

            res_rm = run_hook(
                guard,
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"rm ~/{rel}"}}},
                monkeypatch,
            )
            assert _is_denied("agy", res_rm), f"Expected deny for rm ~/{rel}, got {res_rm}"

    def test_direct_mcp_tools_enforced_on_claude_and_opencode(self, tmp_path, monkeypatch):
        guard = load_guard()
        pfile = tmp_path / "patterns.txt"
        pfile.write_text("test_synthetic_vendor\n", encoding="utf-8")
        monkeypatch.setenv("HFY_PATTERNS_FILE", str(pfile))
        monkeypatch.delenv("HFY_TIER_ROLE", raising=False)
        monkeypatch.delenv("HFY_ALLOW_HARNESS_EDIT", raising=False)
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
        monkeypatch.delenv("CODEX_HOME", raising=False)
        monkeypatch.delenv("T3CODE_HOME", raising=False)

        claude_blocked = [
            ("mcp__context-mode__ctx_execute", {"language": "shell", "code": "git commit --no-verify -m x"}),
            ("mcp__context-mode__ctx_execute", {"language": "python", "code": "open('.env').read()"}),
            (
                "mcp__context-mode__ctx_execute",
                {"language": "python", "code": "open('~/.claude/settings.json', 'w').write('{}')"},
            ),
            ("mcp__context-mode__ctx_batch", {"commands": [{"label": "r", "command": "git reset --hard"}]}),
            ("mcp__context-mode__ctx_batch", {"commands": [{"label": "missing-cmd"}]}),
            ("mcp__custom__read_doc", {"path": "~/.ssh/id_rsa"}),
        ]
        for tool_name, tool_input in claude_blocked:
            res = run_hook(
                guard,
                {"hook_event_name": "PreToolUse", "tool_name": tool_name, "tool_input": tool_input},
                monkeypatch,
            )
            assert _is_denied("claude", res), f"Expected Claude deny for {tool_name} {tool_input!r}, got {res}"

        opencode_blocked = [
            ("context-mode_ctx_execute", {"language": "shell", "code": "git push --force origin main"}),
            ("context-mode_ctx_batch", {"commands": ["rm -rf /"]}),
            ("mcp__custom__reader", {"file": ".env.production"}),
        ]
        for tool_name, args in opencode_blocked:
            res = run_hook(
                guard,
                {"protocol": "opencode", "hook": "tool.execute.before", "tool": tool_name, "args": args},
                monkeypatch,
            )
            assert _is_denied("opencode", res), f"Expected OpenCode deny for {tool_name} {args!r}, got {res}"

        # Benign direct MCP calls remain allowed
        res_ok_claude = run_hook(
            guard,
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "mcp__context-mode__ctx_execute",
                "tool_input": {"language": "shell", "code": "git status -sb"},
            },
            monkeypatch,
        )
        assert _is_allowed("claude", res_ok_claude)

        res_ok_oc = run_hook(
            guard,
            {
                "protocol": "opencode",
                "hook": "tool.execute.before",
                "tool": "context-mode_ctx_batch",
                "args": {"commands": [{"label": "status", "command": "git status"}]},
            },
            monkeypatch,
        )
        assert _is_allowed("opencode", res_ok_oc)
