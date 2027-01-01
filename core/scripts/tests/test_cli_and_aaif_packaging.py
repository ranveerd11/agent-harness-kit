"""TDD tests for Sprint 0 Slice D (Workstream 0.3):
- Thin stdlib `harness-kit` CLI (install, uninstall, verify, doctor, init-repo, --version)
- Bundle root trust boundary, read-only bundle safety, and hermetic temp HOME round-trip
- AAIF `agentskills.io` SKILL.md compliance and zero drift in `packages/fail-closed-agent-guard/`
- Homebrew formula & README/docs hygiene checks
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent.parent.parent
AAIF_DIR = REPO_ROOT / "packages" / "fail-closed-agent-guard"


def _temp_home_env(tmp_path: Path) -> dict[str, str]:
    fake_home = tmp_path / "home"
    fake_home.mkdir(parents=True, exist_ok=True)
    env = {
        "HOME": str(fake_home),
        "XDG_CONFIG_HOME": str(fake_home / ".config"),
        "CODEX_HOME": str(fake_home / ".codex"),
        "T3CODE_HOME": str(fake_home / ".t3code"),
        "GROK_HOME": str(fake_home / ".grok"),
        "COPILOT_HOME": str(fake_home / ".copilot"),
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONPATH": str(REPO_ROOT),
    }
    return env


class TestHarnessKitCLI:
    def test_version_matches_pyproject(self):
        from harness_kit import __version__

        pyproject_txt = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        assert 'name = "agent-harness-kit"' in pyproject_txt
        assert 'harness-kit = "harness_kit.cli:main"' in pyproject_txt
        assert 'agent-harness-kit = "harness_kit.cli:main"' in pyproject_txt

        p = subprocess.run(
            [sys.executable, "-m", "harness_kit.cli", "--version"],
            env={"PYTHONPATH": str(REPO_ROOT), "PATH": os.environ.get("PATH", "/usr/bin:/bin")},
            capture_output=True,
            text=True,
            check=True,
        )
        assert __version__ in p.stdout

    def test_install_doctor_verify_init_repo_and_uninstall_roundtrip(self, tmp_path):
        env = _temp_home_env(tmp_path)
        fake_home = Path(env["HOME"])

        # Install twice (idempotent) for t3code + copilot
        for _ in range(2):
            subprocess.run(
                [sys.executable, "-m", "harness_kit.cli", "install", "--target", "t3code,copilot"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
        assert (fake_home / ".t3code" / ".harness-manifest.json").is_file()
        assert (fake_home / ".copilot" / ".harness-manifest.json").is_file()

        # Verify & doctor pass
        subprocess.run(
            [sys.executable, "-m", "harness_kit.cli", "verify", "--target", "auto", "--skip-tests", "--skip-live"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        subprocess.run(
            [sys.executable, "-m", "harness_kit.cli", "doctor", "--target", "auto"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )

        # init-repo bootstraps a fresh project directory without clobbering existing files
        proj = tmp_path / "sample-proj"
        proj.mkdir()
        subprocess.run(
            [sys.executable, "-m", "harness_kit.cli", "init-repo", "--target", "universal", str(proj)],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        assert (proj / "AGENTS.md").is_file()

        # Uninstall cleans up manifests cleanly
        subprocess.run(
            [sys.executable, "-m", "harness_kit.cli", "uninstall", "--target", "t3code,copilot"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        assert not (fake_home / ".t3code" / ".harness-manifest.json").exists()
        assert not (fake_home / ".copilot" / ".harness-manifest.json").exists()

    def test_invalid_bundle_root_fails_closed(self, tmp_path):
        env = _temp_home_env(tmp_path)
        bad_root = tmp_path / "empty-bundle"
        bad_root.mkdir()
        env["HARNESS_KIT_BUNDLE_ROOT"] = str(bad_root)
        p = subprocess.run(
            [sys.executable, "-m", "harness_kit.cli", "doctor"],
            env=env,
            capture_output=True,
            text=True,
        )
        assert p.returncode != 0


class TestAAIFSkillAndPackagingParity:
    def test_aaif_skill_md_conforms_to_agentskills_spec(self):
        yaml = pytest.importorskip("yaml")
        skill_md = AAIF_DIR / "SKILL.md"
        raw = skill_md.read_text(encoding="utf-8")
        assert "\u2014" not in raw, "SKILL.md must not contain Unicode em-dashes"
        m = re.match(r"^---\n([\s\S]*?)\n---\n", raw)
        assert m, "SKILL.md must begin with YAML frontmatter"
        fm = yaml.safe_load(m.group(1))
        assert isinstance(fm, dict)
        allowed_keys = {"name", "description", "license", "compatibility", "metadata", "allowed-tools"}
        assert set(fm.keys()) <= allowed_keys, f"Unknown AAIF frontmatter keys: {set(fm.keys()) - allowed_keys}"
        name = fm.get("name", "")
        assert name == AAIF_DIR.name
        assert 1 <= len(name) <= 64
        assert re.match(r"^[a-z0-9]+(?:-[a-z0-9]+)*$", name)
        desc = fm.get("description", "")
        assert isinstance(desc, str) and 1 <= len(desc.strip()) <= 1024

    def test_aaif_package_has_zero_drift_from_canonical_sources(self):
        pairs = [
            (REPO_ROOT / "core/scripts/global-harness-guard.py", AAIF_DIR / "scripts/global-harness-guard.py"),
            (REPO_ROOT / "core/scripts/harness_packs.py", AAIF_DIR / "scripts/harness_packs.py"),
            (REPO_ROOT / "core/scripts/harness_audit.py", AAIF_DIR / "scripts/harness_audit.py"),
            (REPO_ROOT / "core/scripts/harness_loop_breaker.py", AAIF_DIR / "scripts/harness_loop_breaker.py"),
            (REPO_ROOT / "core/scripts/harness_scan.py", AAIF_DIR / "scripts/harness_scan.py"),
            (REPO_ROOT / "core/scripts/harness_sandbox.py", AAIF_DIR / "scripts/harness_sandbox.py"),
            (REPO_ROOT / "core/scripts/harness_allow_once.py", AAIF_DIR / "scripts/harness_allow_once.py"),
            (REPO_ROOT / "core/scripts/harness_undo.py", AAIF_DIR / "scripts/harness_undo.py"),
            (REPO_ROOT / "core/scripts/harness_sync.py", AAIF_DIR / "scripts/harness_sync.py"),
            (REPO_ROOT / "core/scripts/openqodex-push-gate.py", AAIF_DIR / "scripts/openqodex-push-gate.py"),
            (REPO_ROOT / "core/scripts/post-tool-secret-scrubber.py", AAIF_DIR / "scripts/post-tool-secret-scrubber.py"),
            (REPO_ROOT / "core/templates/setup-project.sh", AAIF_DIR / "scripts/setup-project.sh"),
            (REPO_ROOT / "targets/claude-code/tier-dispatch.sh", AAIF_DIR / "scripts/tier-dispatch-claude.sh"),
            (REPO_ROOT / "targets/antigravity/hooks.json", AAIF_DIR / "references/antigravity-hooks.json"),
            (REPO_ROOT / "targets/claude-code/settings.base.json", AAIF_DIR / "references/claude-settings.json"),
            (REPO_ROOT / "core/harness/forbidden_attribution_patterns.txt", AAIF_DIR / "references/forbidden_attribution_patterns.txt"),
            (REPO_ROOT / "core/harness/models.claude.env", AAIF_DIR / "references/models.claude.env"),
        ]
        for src, dst in pairs:
            assert dst.is_file(), f"Missing bundled file: {dst}"
            assert src.read_bytes() == dst.read_bytes(), f"Drift detected between {src} and {dst}"

        assert not (REPO_ROOT / "packages" / ".DS_Store").exists()
        assert not (AAIF_DIR / ".DS_Store").exists()

        # Verify the AAIF package is not hidden by .gitignore when inside a git checkout
        if (REPO_ROOT / ".git").exists():
            chk = subprocess.run(
                ["git", "check-ignore", "packages/fail-closed-agent-guard/SKILL.md"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
            )
            assert chk.returncode != 0, "packages/fail-closed-agent-guard/ must not be gitignored"

    def test_homebrew_formula_and_readme_docs_hygiene(self):
        formula = REPO_ROOT / "packaging" / "homebrew" / "agent-harness-kit.rb"
        assert formula.is_file()
        f_txt = formula.read_text(encoding="utf-8")
        assert "class AgentHarnessKit < Formula" in f_txt
        assert "harness-kit" in f_txt
        assert "test do" in f_txt

        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        assert "\u2014" not in readme, "README.md must not contain Unicode em-dashes"
        assert "docs/policy.md" in readme and (REPO_ROOT / "docs/policy.md").is_file()
        assert "docs/harnesses.md" in readme and (REPO_ROOT / "docs/harnesses.md").is_file()
        assert "uvx agent-harness-kit" in readme
        assert "grok-build" in readme
        assert "copilot" in readme
