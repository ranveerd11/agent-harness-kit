"""TDD tests for Workstream 3.3 (#16):
- Core security/harness skills (6) vs opt-in optional workflow skills (13)
- Removal of off-domain personal skill (quantum-computing-expert)
- --with-workflow-skills flag parity between install.sh and Python CLI
- Upgrade/downgrade stale cleanup, user-owned skill preservation, and manifest version fail-closed
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import yaml

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent.parent.parent

EXPECTED_CORE_SKILLS = {
    "code-reviewer",
    "openqodex",
    "pr-preparer",
    "security-reviewer",
    "tdd-guide",
    "tiered-workflow",
}

EXPECTED_OPTIONAL_SKILLS = {
    "backend-api-architect",
    "build-error-resolver",
    "devops-orchestrator",
    "frontend-ui-builder",
    "frontend-ux-architect",
    "playwright-frontend-qa",
    "qa-bug-hunter",
    "reverse-engineer-anything",
    "staff-engineer-plan-reviewer",
    "system-architect",
    "test-automation-specialist",
    "ui-ux-engineer",
    "ux-research-investigator",
}


def _env(tmp_path: Path) -> dict[str, str]:
    fake_home = tmp_path / "home"
    fake_home.mkdir(parents=True, exist_ok=True)
    return {
        "HOME": str(fake_home),
        "XDG_CONFIG_HOME": str(fake_home / ".config"),
        "XDG_STATE_HOME": str(fake_home / ".local" / "state"),
        "CODEX_HOME": str(fake_home / ".codex"),
        "T3CODE_HOME": str(fake_home / ".t3code"),
        "GROK_HOME": str(fake_home / ".grok"),
        "COPILOT_HOME": str(fake_home / ".copilot"),
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONPATH": str(REPO_ROOT),
    }


def _parse_frontmatter(md_path: Path) -> dict:
    lines = md_path.read_text(encoding="utf-8").splitlines()
    assert lines and lines[0].strip() == "---"
    end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
    assert end is not None
    data = yaml.safe_load("\n".join(lines[1:end]))
    assert isinstance(data, dict)
    return data


class TestSkillSplitAndManifest:
    def test_core_and_optional_skills_inventory(self):
        core_dir = REPO_ROOT / "core" / "skills"
        opt_dir = REPO_ROOT / "core" / "optional-skills"
        assert core_dir.is_dir()
        assert opt_dir.is_dir()

        core_names = {p.parent.name for p in core_dir.glob("*/SKILL.md")}
        opt_names = {p.parent.name for p in opt_dir.glob("*/SKILL.md")}

        assert core_names == EXPECTED_CORE_SKILLS
        assert opt_names == EXPECTED_OPTIONAL_SKILLS
        assert not (core_dir / "quantum-computing-expert").exists()
        assert not (opt_dir / "quantum-computing-expert").exists()
        assert core_names.isdisjoint(opt_names)

        seen: set[str] = set()
        for sk in list(core_dir.glob("*/SKILL.md")) + list(opt_dir.glob("*/SKILL.md")):
            fm = _parse_frontmatter(sk)
            name = fm.get("name")
            assert isinstance(name, str) and name.strip()
            assert isinstance(fm.get("description"), str) and fm["description"].strip()
            assert name not in seen, f"Duplicate skill name: {name}"
            seen.add(name)

    def test_default_vs_workflow_skills_matrix_and_cli_parity(self, tmp_path):
        env = _env(tmp_path)
        fake_home = Path(env["HOME"])
        skills_dst = fake_home / ".claude" / "skills"

        # 1. Default install -> 6 core skills only
        subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "claude-code"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        installed_default = {p.parent.name for p in skills_dst.glob("*/SKILL.md")}
        assert installed_default == EXPECTED_CORE_SKILLS
        manifest = json.loads((fake_home / ".claude" / ".harness-manifest.json").read_text(encoding="utf-8"))
        assert manifest.get("workflow_skills") is False

        # 2. Upgrade to --with-workflow-skills -> 6 core + 13 optional
        subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "claude-code", "--with-workflow-skills"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        installed_all = {p.parent.name for p in skills_dst.glob("*/SKILL.md")}
        assert installed_all == (EXPECTED_CORE_SKILLS | EXPECTED_OPTIONAL_SKILLS)
        manifest = json.loads((fake_home / ".claude" / ".harness-manifest.json").read_text(encoding="utf-8"))
        assert manifest.get("workflow_skills") is True

        # 3. Downgrade back to default -> optional skills & empty dirs pruned, core preserved
        subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "claude-code"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        installed_after_downgrade = {p.parent.name for p in skills_dst.glob("*/SKILL.md")}
        assert installed_after_downgrade == EXPECTED_CORE_SKILLS
        for opt_name in EXPECTED_OPTIONAL_SKILLS:
            assert not (skills_dst / opt_name).exists(), f"Stale optional skill dir left behind: {opt_name}"

        # 4. CLI parity on codex with --with-workflow-skills and clean uninstall
        subprocess.run(
            [sys.executable, "-m", "harness_kit.cli", "install", "--target", "codex", "--with-workflow-skills"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        codex_skills = fake_home / ".codex" / "skills"
        assert {p.parent.name for p in codex_skills.glob("*/SKILL.md")} == (
            EXPECTED_CORE_SKILLS | EXPECTED_OPTIONAL_SKILLS
        )
        subprocess.run(
            [sys.executable, "-m", "harness_kit.cli", "uninstall", "--target", "codex"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        assert not (fake_home / ".codex" / ".harness-manifest.json").exists()
        assert list(codex_skills.glob("*/SKILL.md")) == []

    def test_user_owned_colliding_skill_is_never_overwritten_or_deleted(self, tmp_path):
        env = _env(tmp_path)
        fake_home = Path(env["HOME"])
        skills_dst = fake_home / ".claude" / "skills"

        # Pre-create both a colliding optional skill name and a distinct custom skill
        colliding = skills_dst / "backend-api-architect" / "SKILL.md"
        colliding.parent.mkdir(parents=True, exist_ok=True)
        colliding_text = "---\nname: backend-api-architect\ndescription: user custom override\n---\nUSER_OWNED_CONTENT\n"
        colliding.write_text(colliding_text, encoding="utf-8")

        custom = skills_dst / "my-private-skill" / "SKILL.md"
        custom.parent.mkdir(parents=True, exist_ok=True)
        custom_text = "---\nname: my-private-skill\ndescription: private\n---\nKEEP_ME\n"
        custom.write_text(custom_text, encoding="utf-8")

        # Install with workflow skills -> must NOT overwrite user-owned colliding skill
        subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "claude-code", "--with-workflow-skills"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        assert colliding.read_text(encoding="utf-8") == colliding_text
        assert custom.read_text(encoding="utf-8") == custom_text
        # Other optional skills were still installed
        assert (skills_dst / "devops-orchestrator" / "SKILL.md").is_file()

        # Downgrade to default -> must NOT delete user-owned colliding skill
        subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "claude-code"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        assert colliding.read_text(encoding="utf-8") == colliding_text
        assert custom.read_text(encoding="utf-8") == custom_text
        assert not (skills_dst / "devops-orchestrator").exists()

        # Full uninstall -> must NOT delete either user-owned skill
        subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "claude-code", "--uninstall"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        assert colliding.read_text(encoding="utf-8") == colliding_text
        assert custom.read_text(encoding="utf-8") == custom_text

    def test_user_owned_symlink_skill_is_preserved(self, tmp_path):
        env = _env(tmp_path)
        fake_home = Path(env["HOME"])
        dotfiles_skill = tmp_path / "dotfiles" / "qa-SKILL.md"
        dotfiles_skill.parent.mkdir(parents=True, exist_ok=True)
        dotfiles_skill.write_text("---\nname: qa-bug-hunter\ndescription: user symlink\n---\nDOTFILES\n", encoding="utf-8")

        sym_dst = fake_home / ".claude" / "skills" / "qa-bug-hunter" / "SKILL.md"
        sym_dst.parent.mkdir(parents=True, exist_ok=True)
        sym_dst.symlink_to(dotfiles_skill)

        subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "claude-code", "--with-workflow-skills"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        assert sym_dst.is_symlink()
        assert sym_dst.resolve() == dotfiles_skill.resolve()
        assert dotfiles_skill.read_text(encoding="utf-8").endswith("DOTFILES\n")

    def test_manifest_future_version_fails_closed_and_v02_upgrade_prunes_stale(self, tmp_path):
        env = _env(tmp_path)
        fake_home = Path(env["HOME"])
        claude_root = fake_home / ".claude"
        claude_root.mkdir(parents=True, exist_ok=True)
        manifest_path = claude_root / ".harness-manifest.json"

        # 1. Future manifest version must fail closed without overwriting
        future_manifest = {"version": 99, "target": "claude-code", "files": {}, "symlinks": {}}
        manifest_path.write_text(json.dumps(future_manifest), encoding="utf-8")
        proc = subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "claude-code"],
            env=env,
            capture_output=True,
            text=True,
        )
        assert proc.returncode != 0
        assert json.loads(manifest_path.read_text(encoding="utf-8"))["version"] == 99

        # 2. v0.2.x manifest (version 1, no workflow_skills key) with old manifest-owned optional skill
        old_opt = claude_root / "skills" / "backend-api-architect" / "SKILL.md"
        old_opt.parent.mkdir(parents=True, exist_ok=True)
        old_opt.write_text("---\nname: backend-api-architect\ndescription: v0.2\n---\n", encoding="utf-8")
        v02_manifest = {
            "version": 1,
            "target": "claude-code",
            "files": {"skills/backend-api-architect/SKILL.md": "deadbeef"},
            "symlinks": {},
        }
        manifest_path.write_text(json.dumps(v02_manifest), encoding="utf-8")

        subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "claude-code"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        assert not old_opt.exists()
        assert not (claude_root / "skills" / "backend-api-architect").exists()
        assert {p.parent.name for p in (claude_root / "skills").glob("*/SKILL.md")} == EXPECTED_CORE_SKILLS
