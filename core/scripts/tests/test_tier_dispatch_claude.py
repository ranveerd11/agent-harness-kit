"""Integration tests for Claude Code tier-dispatch.sh, install.sh, and setup-project.sh."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
# Works both inside agent-harness-kit repo and when installed into ~/.claude/scripts/tests
REPO_ROOT = TESTS_DIR.parent.parent.parent if (TESTS_DIR.parent.parent.parent / "install.sh").is_file() else None
CLAUDE_DISPATCH = (
    (REPO_ROOT / "targets" / "claude-code" / "tier-dispatch.sh")
    if REPO_ROOT
    else (TESTS_DIR.parent / "tier-dispatch.sh")
)
MODELS_CLAUDE_ENV = (
    (REPO_ROOT / "core" / "harness" / "models.claude.env")
    if REPO_ROOT
    else (Path.home() / ".claude" / "harness" / "models.env")
)


def make_fake_claude(tmp_path: Path) -> tuple[Path, Path]:
    rec = tmp_path / "claude_rec.json"
    fake = tmp_path / "fake_claude"
    fake.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        f"rec = {str(rec)!r}\n"
        "args = sys.argv[1:]\n"
        "if args == ['--version']:\n"
        "    print('2.1.0 (Claude Code)')\n"
        "    sys.exit(0)\n"
        "with open(rec, 'w', encoding='utf-8') as fh:\n"
        "    json.dump({'argv': args, 'depth': os.environ.get('HFY_TIER_DEPTH'), 'role': os.environ.get('HFY_TIER_ROLE')}, fh)\n"
        "print('PASS\\nAll clear.')\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    return fake, rec


class TestClaudeTierDispatch:
    def test_validate_models_and_checkpoints_and_recursion_guard(self, tmp_path):
        fake_claude, rec = make_fake_claude(tmp_path)
        env = {
            **os.environ,
            "CLAUDE_BIN": str(fake_claude),
            "HFY_MODELS_ENV": str(MODELS_CLAUDE_ENV),
        }
        env.pop("HFY_TIER_DEPTH", None)

        p_val = subprocess.run(
            ["bash", str(CLAUDE_DISPATCH), "validate-models"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert p_val.returncode == 0, p_val.stderr
        assert "builder=sonnet(medium)" in p_val.stdout
        assert "advisor=opus(high)" in p_val.stdout

        p_adv = subprocess.run(
            ["bash", str(CLAUDE_DISPATCH), "advisor", "--checkpoint", "plan", "--cwd", str(tmp_path), "--", "check plan"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert p_adv.returncode == 0, p_adv.stderr
        data = json.loads(rec.read_text(encoding="utf-8"))
        assert data["depth"] == "1"
        assert data["role"] == "advisor"
        assert "--model" in data["argv"] and "opus" in data["argv"]
        assert "--no-session-persistence" in data["argv"]
        assert "--allowedTools" in data["argv"] and "Read,Grep,Glob" in data["argv"]

        # Deep mode uses max effort
        p_deep = subprocess.run(
            ["bash", str(CLAUDE_DISPATCH), "advisor", "--checkpoint", "diff", "--deep", "--cwd", str(tmp_path), "--", "audit"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert p_deep.returncode == 0, p_deep.stderr
        data_deep = json.loads(rec.read_text(encoding="utf-8"))
        assert "max" in data_deep["argv"]

        # Recursion depth guard
        p_nested = subprocess.run(
            ["bash", str(CLAUDE_DISPATCH), "scout", "--cwd", str(tmp_path), "--", "find"],
            env={**env, "HFY_TIER_DEPTH": "1"},
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert p_nested.returncode == 3

        # Invalid slug blocked
        p_bad = subprocess.run(
            ["bash", str(CLAUDE_DISPATCH), "scout", "--model", "--evil", "--cwd", str(tmp_path), "--", "find"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert p_bad.returncode == 2


class TestInstallerAndBootstrapper:
    def test_install_claude_code_into_isolated_home_preserves_existing_hooks(self, tmp_path):
        if REPO_ROOT is None:
            return
        fake_home = tmp_path / "home"
        claude_dir = fake_home / ".claude"
        claude_dir.mkdir(parents=True)
        # Pre-existing settings with context-mode hook
        (claude_dir / "settings.json").write_text(
            json.dumps(
                {
                    "customUserFlag": True,
                    "hooks": {
                        "PreToolUse": [
                            {"matcher": "WebFetch", "hooks": [{"type": "command", "command": "context-mode hook --agent claude-code"}]}
                        ]
                    },
                }
            ),
            encoding="utf-8",
        )

        env = {**os.environ, "HOME": str(fake_home)}
        p_dry = subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "claude-code", "--dry-run"],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert p_dry.returncode == 0, p_dry.stderr
        assert not (claude_dir / "CLAUDE.md").exists()

        p_real = subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "claude-code"],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert p_real.returncode == 0, p_real.stderr
        assert (claude_dir / "CLAUDE.md").is_file()
        assert (claude_dir / "scripts" / "global-harness-guard.py").is_file()
        assert (claude_dir / "agents" / "repo-scout.md").is_file()
        assert (claude_dir / "agents" / "strategic-advisor.md").is_file()

        merged = json.loads((claude_dir / "settings.json").read_text(encoding="utf-8"))
        assert merged["customUserFlag"] is True
        pre = merged["hooks"]["PreToolUse"]
        assert len(pre) == 3
        assert pre[0]["matcher"] == ".*"
        assert "global-harness-guard.py" in pre[0]["hooks"][0]["command"]
        assert "openqodex-push-gate.py" in pre[1]["hooks"][0]["command"]
        assert "context-mode" in pre[2]["hooks"][0]["command"]

        # Test setup-project.sh --target claude-code on a fresh git repo
        proj = tmp_path / "sample-repo"
        proj.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
        p_proj = subprocess.run(
            ["bash", str(claude_dir / "templates" / "setup-project.sh"), "--target", "claude-code", str(proj)],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert p_proj.returncode == 0, p_proj.stderr
        assert (proj / "CLAUDE.md").is_file()
        assert (proj / ".git" / "hooks" / "commit-msg").is_file()
