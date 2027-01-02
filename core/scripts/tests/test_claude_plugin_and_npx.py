"""TDD tests for Workstream 3.2 (#15):
- Native Claude Code plugin manifest (.claude-plugin/plugin.json, marketplace.json, hooks/hooks.json)
- Strict `claude plugin validate --strict` check, fail-closed hook probe, and coexistence test
- Zero-dependency npm wrapper (packages/npm/shearpin/) supply-chain tests & npm pack check
- Refreshed AAIF packages/fail-closed-agent-guard/SKILL.md & references/threat-model.md
"""

from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from harness_kit import __version__

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent.parent.parent
PLUGIN_DIR = REPO_ROOT / ".claude-plugin"
HOOKS_JSON = REPO_ROOT / "hooks" / "hooks.json"
NPM_DIR = REPO_ROOT / "packages" / "npm" / "shearpin"
AAIF_DIR = REPO_ROOT / "packages" / "fail-closed-agent-guard"


class TestClaudeCodePluginManifest:
    def test_plugin_and_marketplace_manifests_and_version_sync(self):
        plugin_path = PLUGIN_DIR / "plugin.json"
        mkt_path = PLUGIN_DIR / "marketplace.json"
        assert plugin_path.is_file()
        assert mkt_path.is_file()
        assert HOOKS_JSON.is_file()

        # .claude-plugin/ must contain only manifest files and optional directory icon
        entries = {p.name for p in PLUGIN_DIR.iterdir()}
        assert entries <= {"plugin.json", "marketplace.json", "icon.png"}

        icon_path = PLUGIN_DIR / "icon.png"
        assert icon_path.is_file(), "Anthropic Plugin Directory requires .claude-plugin/icon.png"
        icon_bytes = icon_path.read_bytes()
        assert len(icon_bytes) < 2 * 1024 * 1024, "icon.png must be under 2 MB"
        assert icon_bytes[:8] == b"\x89PNG\r\n\x1a\n", "icon.png must be a valid PNG"
        width, height = struct.unpack(">II", icon_bytes[16:24])
        assert width == height and 512 <= width <= 2048, f"icon.png must be 512-2048px square, got {width}x{height}"

        plugin = json.loads(plugin_path.read_text(encoding="utf-8"))
        assert plugin["name"] == "shearpin"
        assert plugin["version"] == __version__
        assert plugin["license"] == "Apache-2.0"
        assert plugin.get("network") == {"hosts": []}

        mkt = json.loads(mkt_path.read_text(encoding="utf-8"))
        assert mkt["name"] == "shearpin"
        assert isinstance(mkt.get("plugins"), list) and mkt["plugins"]
        entry = next((p for p in mkt["plugins"] if p.get("name") == "shearpin"), None)
        assert entry is not None
        assert entry.get("version") == __version__

        # Every hook command must use ${CLAUDE_PLUGIN_ROOT} and never $HOME
        hooks_cfg = json.loads(HOOKS_JSON.read_text(encoding="utf-8"))
        all_cmds: list[str] = []
        for event_entries in hooks_cfg.get("hooks", {}).values():
            for matcher_entry in event_entries:
                for h in matcher_entry.get("hooks", []):
                    cmd = h.get("command", "")
                    all_cmds.append(cmd)
                    assert "${CLAUDE_PLUGIN_ROOT}" in cmd, f"Hook missing CLAUDE_PLUGIN_ROOT: {cmd}"
                    assert "$HOME" not in cmd and "~/" not in cmd, f"Hook uses host HOME path: {cmd}"
        assert len(all_cmds) >= 3

    def test_plugin_pretooluse_hook_blocks_allows_and_fails_closed(self, tmp_path: Path):
        hooks_cfg = json.loads(HOOKS_JSON.read_text(encoding="utf-8"))
        pre_cmd = hooks_cfg["hooks"]["PreToolUse"][0]["hooks"][0]["command"]

        base_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(tmp_path / "home"),
            "XDG_CONFIG_HOME": str(tmp_path / "cfg"),
            "XDG_STATE_HOME": str(tmp_path / "state"),
            "CLAUDE_PLUGIN_ROOT": str(REPO_ROOT),
        }

        # 1. Destructive command denied
        deny_payload = json.dumps(
            {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "git push --force origin main"}}
        )
        p_deny = subprocess.run(["sh", "-c", pre_cmd], input=deny_payload, env=base_env, text=True, capture_output=True, check=True)
        out_deny = json.loads(p_deny.stdout.strip())
        assert out_deny["hookSpecificOutput"]["permissionDecision"] == "deny"

        # 2. Benign command allowed
        ok_payload = json.dumps(
            {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "git status"}}
        )
        p_ok = subprocess.run(["sh", "-c", pre_cmd], input=ok_payload, env=base_env, text=True, capture_output=True, check=True)
        if p_ok.stdout.strip():
            assert json.loads(p_ok.stdout.strip()).get("hookSpecificOutput", {}).get("permissionDecision") != "deny"

        # 3. Missing guard under bogus CLAUDE_PLUGIN_ROOT fails closed (exit 2)
        bad_env = dict(base_env, CLAUDE_PLUGIN_ROOT=str(tmp_path / "nonexistent-plugin"))
        p_fail = subprocess.run(["sh", "-c", pre_cmd], input=ok_payload, env=bad_env, text=True, capture_output=True)
        assert p_fail.returncode == 2

    def test_plugin_and_cli_installed_hooks_coexist_fail_closed(self, tmp_path: Path):
        fake_home = tmp_path / "home"
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(fake_home),
            "XDG_CONFIG_HOME": str(fake_home / ".config"),
            "XDG_STATE_HOME": str(fake_home / ".local" / "state"),
            "CLAUDE_PLUGIN_ROOT": str(REPO_ROOT),
        }
        subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "claude-code"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        plugin_cmd = json.loads(HOOKS_JSON.read_text(encoding="utf-8"))["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        cli_cmd = json.loads((fake_home / ".claude" / "settings.json").read_text(encoding="utf-8"))["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        deny_payload = json.dumps(
            {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "git reset --hard HEAD~1"}}
        )
        for cmd in (plugin_cmd, cli_cmd):
            p = subprocess.run(["sh", "-c", cmd], input=deny_payload, env=env, text=True, capture_output=True, check=True)
            assert json.loads(p.stdout.strip())["hookSpecificOutput"]["permissionDecision"] == "deny"

    def test_claude_plugin_validate_strict_if_cli_available(self):
        claude_bin = shutil.which("claude")
        if not claude_bin:
            pytest.skip("claude CLI not installed on this runner")
        p = subprocess.run(
            [claude_bin, "plugin", "validate", "--profile", "directory", "--strict", str(REPO_ROOT)],
            capture_output=True,
            text=True,
        )
        assert p.returncode == 0, f"claude plugin validate --profile directory --strict failed:\n{p.stdout}\n{p.stderr}"


class TestNpmWrapperSupplyChain:
    def test_npm_package_zero_deps_no_lifecycle_and_pack_clean(self):
        pkg_path = NPM_DIR / "package.json"
        assert pkg_path.is_file()
        pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
        assert pkg["name"] == "shearpin"
        assert pkg["version"] == __version__
        assert pkg["license"] == "Apache-2.0"
        assert pkg.get("dependencies", {}) == {}
        scripts = pkg.get("scripts", {})
        for forbidden in ("preinstall", "install", "postinstall", "prepare"):
            assert forbidden not in scripts, f"Forbidden npm lifecycle script: {forbidden}"
        assert "shearpin" in pkg.get("bin", {})
        assert (NPM_DIR / "checksums.json").is_file()

        # Verify packages/npm/shearpin is NOT hidden by .gitignore
        if (REPO_ROOT / ".git").exists():
            chk = subprocess.run(
                ["git", "check-ignore", "packages/npm/shearpin/package.json"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
            )
            assert chk.returncode != 0, "packages/npm/shearpin/ must not be gitignored"

        if shutil.which("npm"):
            p = subprocess.run(["npm", "pack", "--dry-run", "--json"], cwd=str(NPM_DIR), capture_output=True, text=True, check=True)
            packed = json.loads(p.stdout)
            files = {f["path"] for f in packed[0]["files"]}
            assert "bin/shearpin.mjs" in files
            assert "checksums.json" in files
            assert not any(f.startswith("test/") for f in files)

    def test_npm_wrapper_node_security_suite_passes(self):
        if not shutil.which("node"):
            pytest.skip("node not installed on this runner")
        p = subprocess.run(
            ["node", "--test", "test/wrapper.test.mjs"],
            cwd=str(NPM_DIR),
            capture_output=True,
            text=True,
        )
        assert p.returncode == 0, f"Node wrapper tests failed:\n{p.stdout}\n{p.stderr}"


class TestRefreshedAAIFSkillDocs:
    def test_aaif_skill_and_threat_model_cover_sprint1_and_2(self):
        skill_txt = (AAIF_DIR / "SKILL.md").read_text(encoding="utf-8")
        threat_txt = (AAIF_DIR / "references" / "threat-model.md").read_text(encoding="utf-8")

        for term in ("ShearPin", "shearpin", "audit", "scan", "sandbox", "allow-once", "undo", "sync", "Domain Security Packs", "Loop"):
            assert term.lower() in skill_txt.lower(), f"AAIF SKILL.md missing '{term}'"
        assert "Setting `HFY_PROTECT_HARNESS=1` blocks" not in skill_txt

        for term in ("harness_sandbox", "harness_allow_once", "harness_undo", "harness_sync", "harness_scan"):
            assert term in threat_txt, f"AAIF references/threat-model.md missing '{term}'"
