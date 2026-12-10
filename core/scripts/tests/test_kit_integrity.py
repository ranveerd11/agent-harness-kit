"""Strict YAML, JSON, and kit structural integrity tests."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent.parent.parent if (TESTS_DIR.parent.parent.parent / "install.sh").is_file() else None


def _parse_frontmatter(md_path: Path) -> dict:
    lines = md_path.read_text(encoding="utf-8").splitlines()
    assert lines and lines[0].strip() == "---", f"Missing opening frontmatter in {md_path}"
    end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
    assert end is not None, f"Missing closing frontmatter in {md_path}"
    parsed = yaml.safe_load("\n".join(lines[1:end]))
    assert isinstance(parsed, dict), f"Frontmatter in {md_path} is not a dict"
    return parsed


class TestKitIntegrity:
    def test_all_skills_rules_and_agents_parse_strict_yaml(self):
        if REPO_ROOT is None:
            return
        skills = list((REPO_ROOT / "core" / "skills").glob("*/SKILL.md"))
        assert len(skills) >= 15
        seen: set[str] = set()
        for sk in skills:
            fm = _parse_frontmatter(sk)
            name = fm.get("name")
            assert isinstance(name, str) and name.strip()
            assert isinstance(fm.get("description"), str) and fm["description"].strip()
            assert name not in seen, f"Duplicate skill {name}"
            seen.add(name)

        for rule in (REPO_ROOT / "core" / "rules").glob("*.md"):
            fm = _parse_frontmatter(rule)
            assert fm.get("trigger") in {"always_on", "model_decision", "glob", "manual"}

        for agent_md in (REPO_ROOT / "targets" / "claude-code" / "agents").glob("*.md"):
            fm = _parse_frontmatter(agent_md)
            assert fm.get("name") and fm.get("model") in {"haiku", "sonnet", "opus"}
            assert isinstance(fm.get("tools"), list) and "Read" in fm["tools"]
            assert isinstance(fm.get("disallowedTools"), list) and "Bash" in fm["disallowedTools"]

    def test_hook_templates_have_valid_target_specific_matchers(self):
        if REPO_ROOT is None:
            return
        claude_cfg = json.loads((REPO_ROOT / "targets" / "claude-code" / "settings.base.json").read_text(encoding="utf-8"))
        assert claude_cfg["hooks"]["PreToolUse"][0]["matcher"] == ".*"

        agy_cfg = json.loads((REPO_ROOT / "targets" / "antigravity" / "hooks.json").read_text(encoding="utf-8"))
        assert agy_cfg["global-harness-guard"]["PreToolUse"][0]["matcher"] == "*"
