"""Strict YAML, JSON, target config, and open-source hygiene integrity tests."""

from __future__ import annotations

import json
import re
from pathlib import Path

import yaml

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent.parent.parent if (TESTS_DIR.parent.parent.parent / "install.sh").is_file() else None

ABS_HOME_PATH_RE = re.compile(r"(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/)")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
ALLOWED_EMAIL_DOMAINS = ("example.com", "example.org", "users.noreply.github.com", "anthropic.com")
REFERRAL_URL_RE = re.compile(r"https?://[^\s)]+/r/[A-Za-z0-9_-]+")
PERSONAL_WORKFLOW_RE = re.compile(r"\b(?:apply-review|01-candidate-profile\.md|03-writing-style\.md)\b")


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
        core_skills = list((REPO_ROOT / "core" / "skills").glob("*/SKILL.md"))
        optional_skills = list((REPO_ROOT / "core" / "optional-skills").glob("*/SKILL.md"))
        assert len(core_skills) == 6
        assert len(optional_skills) == 13
        seen: set[str] = set()
        for sk in core_skills + optional_skills:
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

        expected_agy_agents = {
            "repo-scout": {"model": None, "tools": ["read_file", "search_web", "send_message"]},
            "strategic-advisor": {"model": "pro", "tools": ["read_file", "send_message"]},
        }
        forbidden_ro_tools = {"run_command", "write_file", "edit_file", "call_mcp_tool", "invoke_subagent", "swarm", "run_workflow"}
        for agent_md in (REPO_ROOT / "targets" / "antigravity" / "agents").glob("*/agent.md"):
            fm = _parse_frontmatter(agent_md)
            name = fm.get("name")
            assert name in expected_agy_agents and fm.get("subagent") is True
            assert fm.get("commandExecutionPolicy") == "off"
            assert fm.get("model") == expected_agy_agents[name]["model"]
            tools = fm.get("tools")
            assert tools == expected_agy_agents[name]["tools"], f"Unexpected tools in {agent_md}: {tools}"
            assert not (set(tools) & forbidden_ro_tools), f"Mutating tool in read-only agent {agent_md}: {tools}"

    def test_all_five_target_templates_and_configs_are_valid(self):
        if REPO_ROOT is None:
            return
        claude_cfg = json.loads((REPO_ROOT / "targets" / "claude-code" / "settings.base.json").read_text(encoding="utf-8"))
        assert claude_cfg["hooks"]["PreToolUse"][0]["matcher"] == ".*"

        agy_cfg = json.loads((REPO_ROOT / "targets" / "antigravity" / "hooks.json").read_text(encoding="utf-8"))
        assert agy_cfg["global-harness-guard"]["PreToolUse"][0]["matcher"] == "*"

        opencode_cfg = json.loads((REPO_ROOT / "targets" / "opencode" / "opencode.base.json").read_text(encoding="utf-8"))
        assert opencode_cfg["$schema"] == "https://opencode.ai/config.json"
        assert "git push --force*" in opencode_cfg["permission"]["bash"]
        assert (REPO_ROOT / "targets" / "opencode" / "plugins" / "global-harness-guard.ts").is_file()

        codex_toml = (REPO_ROOT / "targets" / "codex" / "config.managed.toml").read_text(encoding="utf-8")
        assert "sandbox_mode" in codex_toml

        t3_cfg = json.loads((REPO_ROOT / "targets" / "t3code" / "t3code-harness.json").read_text(encoding="utf-8"))
        assert t3_cfg["readOnlyTowardProviders"] is True

    def test_public_repo_has_no_personal_paths_emails_referrals_or_em_dashes(self):
        if REPO_ROOT is None:
            return
        scan_roots = [
            REPO_ROOT / "core",
            REPO_ROOT / "targets",
            REPO_ROOT / "docs",
            REPO_ROOT / ".github",
        ]
        root_files = [
            REPO_ROOT / f
            for f in ("README.md", "NOTICE.md", "CONTRIBUTING.md", "SECURITY.md", "CODE_OF_CONDUCT.md", "CHANGELOG.md", "LICENSE", "install.sh", "verify-machine.sh", "versions.lock", "pyproject.toml", "Makefile")
            if (REPO_ROOT / f).is_file()
        ]
        candidates = list(root_files)
        for root in scan_roots:
            if root.is_dir():
                for p in root.rglob("*"):
                    if p.is_file() and p.suffix in {".md", ".py", ".sh", ".json", ".toml", ".ts", ".yml", ".yaml", ".txt", ".template"}:
                        candidates.append(p)

        for path in candidates:
            rel = path.relative_to(REPO_ROOT).as_posix()
            if rel == "core/scripts/tests/test_kit_integrity.py":
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            assert "\u2014" not in text, f"Unicode em-dash found in {rel}"
            assert not ABS_HOME_PATH_RE.search(text), f"Hardcoded absolute home path found in {rel}"
            assert not REFERRAL_URL_RE.search(text), f"Referral/affiliate link found in {rel}"
            assert not PERSONAL_WORKFLOW_RE.search(text), f"Personal workflow reference found in {rel}"
            for email in EMAIL_RE.findall(text):
                domain = email.split("@", 1)[1].lower()
                assert any(domain == d or domain.endswith("." + d) for d in ALLOWED_EMAIL_DOMAINS), (
                    f"Unexpected personal email '{email}' found in {rel}"
                )

    def test_pinned_versions_match_versions_lock(self):
        if REPO_ROOT is None:
            return
        lock_vars: dict[str, str] = {}
        for line in (REPO_ROOT / "versions.lock").read_text(encoding="utf-8").splitlines():
            m = re.match(r'^([A-Z0-9_]+)="([^"]+)"$', line.strip())
            if m:
                lock_vars[m.group(1)] = m.group(2)

        expected_pkgs = {
            "openqodex": lock_vars["OPENQODEX_VERSION"],
            "rea-agents": lock_vars["REA_AGENTS_VERSION"],
            "context-mode": lock_vars["CONTEXT_MODE_VERSION"],
        }
        pkg_re = re.compile(r"\b(openqodex|rea-agents|context-mode)@([0-9]+\.[0-9]+\.[0-9]+)\b")

        for root in (REPO_ROOT / "core", REPO_ROOT / "targets"):
            for p in root.rglob("*"):
                if not p.is_file() or p.suffix not in {".py", ".sh", ".md", ".json", ".ts"}:
                    continue
                rel = p.relative_to(REPO_ROOT).as_posix()
                if rel == "core/scripts/tests/test_kit_integrity.py":
                    continue
                for pkg, ver in pkg_re.findall(p.read_text(encoding="utf-8", errors="ignore")):
                    assert ver == expected_pkgs[pkg], (
                        f"Version drift in {rel}: found {pkg}@{ver}, expected {pkg}@{expected_pkgs[pkg]} from versions.lock"
                    )
