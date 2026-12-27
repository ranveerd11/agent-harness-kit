"""Multi-target installer, manifest/idempotency, uninstall, and dispatcher tests."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent.parent.parent if (TESTS_DIR.parent.parent.parent / "install.sh").is_file() else None


def _make_fake_cli(tmp_path: Path, name: str) -> tuple[Path, Path]:
    rec = tmp_path / f"{name}_rec.json"
    fake = tmp_path / f"fake_{name}"
    fake.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        f"rec = {str(rec)!r}\n"
        "args = sys.argv[1:]\n"
        "if args == ['--version']:\n"
        f"    print('{name} 1.0.0')\n"
        "    sys.exit(0)\n"
        "with open(rec, 'w', encoding='utf-8') as fh:\n"
        "    json.dump({'argv': args, 'depth': os.environ.get('HFY_TIER_DEPTH'), 'role': os.environ.get('HFY_TIER_ROLE')}, fh)\n"
        "print('PASS')\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    return fake, rec


class TestMultiTargetInstaller:
    def test_all_targets_install_idempotency_stale_cleanup_and_uninstall(self, tmp_path):
        if REPO_ROOT is None:
            return
        fake_home = tmp_path / "home"
        fake_home.mkdir()
        env = {**os.environ, "HOME": str(fake_home)}
        env.pop("CODEX_HOME", None)
        env.pop("XDG_CONFIG_HOME", None)
        env.pop("T3CODE_HOME", None)

        # Pre-seed user configs to verify preservation
        (fake_home / ".codex").mkdir(parents=True)
        (fake_home / ".codex" / "config.toml").write_text('model = "user-custom-model"\n', encoding="utf-8")
        (fake_home / ".config" / "opencode").mkdir(parents=True)
        (fake_home / ".config" / "opencode" / "opencode.json").write_text(
            json.dumps({"model": "user/model", "customKey": True}) + "\n", encoding="utf-8"
        )

        # 1. Dry-run makes zero writes
        p_dry = subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "all", "--dry-run"],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert p_dry.returncode == 0, p_dry.stderr
        assert not (fake_home / ".claude").exists()
        assert not (fake_home / ".t3code").exists()

        # 2. Invalid target rejected before any write
        p_bad = subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "claude-code,bogus-harness"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert p_bad.returncode == 2
        assert not (fake_home / ".claude").exists()

        # 3. Real install for all 5 targets
        p_all = subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "all"],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert p_all.returncode == 0, p_all.stderr

        # Verify all 5 roots and manifests
        assert (fake_home / ".claude" / ".harness-manifest.json").is_file()
        assert (fake_home / ".gemini" / "config" / ".harness-manifest.json").is_file()
        assert (fake_home / ".gemini" / "config" / "GEMINI.md").is_symlink()
        assert (fake_home / ".codex" / ".harness-manifest.json").is_file()
        assert (fake_home / ".config" / "opencode" / ".harness-manifest.json").is_file()
        assert (fake_home / ".config" / "opencode" / "plugins" / "global-harness-guard.ts").is_file()
        assert (fake_home / ".t3code" / ".harness-manifest.json").is_file()

        # Verify Codex user config preserved + managed block added
        codex_toml = (fake_home / ".codex" / "config.toml").read_text(encoding="utf-8")
        assert 'model = "user-custom-model"' in codex_toml
        assert "# BEGIN agent-harness-kit" in codex_toml
        assert "# END agent-harness-kit" in codex_toml

        # Verify OpenCode user config preserved + permission rules merged
        oc_cfg = json.loads((fake_home / ".config" / "opencode" / "opencode.json").read_text(encoding="utf-8"))
        assert oc_cfg["model"] == "user/model"
        assert oc_cfg["customKey"] is True
        assert oc_cfg["permission"]["bash"]["git push --force*"] == "deny"

        # 4. Idempotency: second run causes zero churn on mtimes
        guard_claude = fake_home / ".claude" / "scripts" / "global-harness-guard.py"
        mtime_before = guard_claude.stat().st_mtime_ns
        p_all2 = subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "all"],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert p_all2.returncode == 0, p_all2.stderr
        assert guard_claude.stat().st_mtime_ns == mtime_before

        # 5. Stale file cleanup via manifest
        stale_file = fake_home / ".codex" / "rules" / "obsolete-rule.md"
        stale_file.write_text("stale\n", encoding="utf-8")
        manifest_path = fake_home / ".codex" / ".harness-manifest.json"
        mdata = json.loads(manifest_path.read_text(encoding="utf-8"))
        mdata["files"]["rules/obsolete-rule.md"] = "deadbeef"
        manifest_path.write_text(json.dumps(mdata), encoding="utf-8")
        p_clean = subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "codex"],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert p_clean.returncode == 0, p_clean.stderr
        assert not stale_file.exists()

        # 6. Universal project bootstrapper
        proj = tmp_path / "universal-repo"
        proj.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
        p_proj = subprocess.run(
            ["bash", str(fake_home / ".codex" / "templates" / "setup-project.sh"), "--target", "universal", str(proj)],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert p_proj.returncode == 0, p_proj.stderr
        assert (proj / "AGENTS.md").is_file()
        assert (proj / "CLAUDE.md").is_symlink()
        assert (proj / "GEMINI.md").is_symlink()
        assert (proj / ".git" / "hooks" / "commit-msg").is_file()

        # 7. Uninstall round-trip restores user configs and removes managed files
        p_un = subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "all", "--uninstall"],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert p_un.returncode == 0, p_un.stderr
        assert not (fake_home / ".claude" / ".harness-manifest.json").exists()
        assert not (fake_home / ".codex" / "scripts" / "global-harness-guard.py").exists()
        codex_after = (fake_home / ".codex" / "config.toml").read_text(encoding="utf-8")
        assert 'model = "user-custom-model"' in codex_after
        assert "# BEGIN agent-harness-kit" not in codex_after
        oc_after = json.loads((fake_home / ".config" / "opencode" / "opencode.json").read_text(encoding="utf-8"))
        assert oc_after["customKey"] is True
        assert "permission" not in oc_after

    def test_corrupt_json_aborts_without_overwriting(self, tmp_path):
        if REPO_ROOT is None:
            return
        fake_home = tmp_path / "home"
        oc_dir = fake_home / ".config" / "opencode"
        oc_dir.mkdir(parents=True)
        corrupt = oc_dir / "opencode.json"
        corrupt.write_text("{corrupt-json", encoding="utf-8")
        env = {**os.environ, "HOME": str(fake_home)}
        env.pop("XDG_CONFIG_HOME", None)

        proc = subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "opencode"],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode != 0
        assert corrupt.read_text(encoding="utf-8") == "{corrupt-json"

    def test_auto_target_installs_only_detected_roots(self, tmp_path):
        if REPO_ROOT is None:
            return
        fake_home = tmp_path / "home"
        (fake_home / ".codex").mkdir(parents=True)
        # Use a restricted, platform-neutral PATH so host CLI binaries aren't detected
        py_bin_dir = str(Path(sys.executable).resolve().parent)
        env = {
            "HOME": str(fake_home),
            "PATH": os.pathsep.join([py_bin_dir, "/usr/bin", "/bin"]),
        }
        proc = subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "auto"],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 0, proc.stderr
        assert (fake_home / ".codex" / ".harness-manifest.json").is_file()
        assert not (fake_home / ".t3code").exists()

    def test_shared_agent_skills_symlinks_and_mcp_json_merge(self, tmp_path):
        if REPO_ROOT is None:
            return
        fake_home = tmp_path / "home"
        shared_skill = fake_home / ".agents" / "skills" / "custom-shared-skill"
        shared_skill.mkdir(parents=True)
        (shared_skill / "SKILL.md").write_text("---\nname: custom-shared-skill\ndescription: test\n---\n", encoding="utf-8")

        env = {**os.environ, "HOME": str(fake_home)}
        env.pop("XDG_CONFIG_HOME", None)

        proc = subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "antigravity,opencode", "--install-mcp"],
            env=env,
            capture_output=True,
            text=True,
            timeout=45,
        )
        assert proc.returncode == 0, proc.stderr

        # Shared ~/.agents/skills symlinked into both targets and tracked in manifest
        agy_link = fake_home / ".gemini" / "config" / "skills" / "custom-shared-skill"
        oc_link = fake_home / ".config" / "opencode" / "skills" / "custom-shared-skill"
        assert agy_link.is_symlink() and agy_link.resolve() == shared_skill.resolve()
        assert oc_link.is_symlink() and oc_link.resolve() == shared_skill.resolve()

        # MCP servers merged into Antigravity mcp_config.json and OpenCode opencode.json
        agy_mcp = json.loads((fake_home / ".gemini" / "config" / "mcp_config.json").read_text(encoding="utf-8"))
        assert "openqodex" in agy_mcp["mcpServers"] and "rea" in agy_mcp["mcpServers"]
        oc_cfg = json.loads((fake_home / ".config" / "opencode" / "opencode.json").read_text(encoding="utf-8"))
        assert "openqodex" in oc_cfg["mcp"] and "rea" in oc_cfg["mcp"]

        # Uninstall removes the manifest-tracked shared skill symlink without deleting ~/.agents/skills source
        p_un = subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "antigravity,opencode", "--uninstall"],
            env=env,
            capture_output=True,
            text=True,
            timeout=45,
        )
        assert p_un.returncode == 0, p_un.stderr
        assert not agy_link.exists()
        assert not oc_link.exists()
        assert (shared_skill / "SKILL.md").is_file()

    def test_optional_skill_bridges_installed_only_when_skills_present(self, tmp_path):
        if REPO_ROOT is None:
            return
        fake_home = tmp_path / "home"
        fake_home.mkdir()
        env = {**os.environ, "HOME": str(fake_home)}
        env.pop("XDG_CONFIG_HOME", None)

        # Without ~/.agents/skills/{hallmark,modern-web-guidance}, optional bridges are skipped
        p1 = subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "claude-code,antigravity"],
            env=env,
            capture_output=True,
            text=True,
            timeout=45,
        )
        assert p1.returncode == 0, p1.stderr
        assert not (fake_home / ".claude" / "scripts" / "modern-web-bridge.py").exists()
        assert not (fake_home / ".claude" / "scripts" / "hallmark-claude-review.py").exists()
        assert not (fake_home / ".gemini" / "config" / "scripts" / "hallmark-agy-review.py").exists()

        # Adding optional user skills and re-running install.sh installs the bridges
        for skill_name in ("hallmark", "modern-web-guidance"):
            sdir = fake_home / ".agents" / "skills" / skill_name
            sdir.mkdir(parents=True)
            (sdir / "SKILL.md").write_text(f"---\nname: {skill_name}\ndescription: test\n---\n", encoding="utf-8")

        p2 = subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "claude-code,antigravity"],
            env=env,
            capture_output=True,
            text=True,
            timeout=45,
        )
        assert p2.returncode == 0, p2.stderr
        assert (fake_home / ".claude" / "scripts" / "modern-web-bridge.py").is_file()
        assert (fake_home / ".claude" / "scripts" / "hallmark-claude-review.py").is_file()
        assert (fake_home / ".gemini" / "config" / "scripts" / "hallmark-agy-review.py").is_file()
        assert (fake_home / ".gemini" / "config" / "scripts" / "modern-web-bridge.py").is_file()

        # Verify AGY tier-dispatch.sh web-guidance invokes modern-web-bridge.py
        p_wg = subprocess.run(
            ["bash", str(fake_home / ".gemini" / "config" / "scripts" / "tier-dispatch.sh"), "web-guidance", "--help"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert p_wg.returncode == 0, p_wg.stderr
        assert "web-guidance" in p_wg.stderr

    def test_verify_machine_supports_auto_and_comma_targets(self, tmp_path):
        if REPO_ROOT is None:
            return
        fake_home = tmp_path / "home"
        fake_home.mkdir()
        env = {**os.environ, "HOME": str(fake_home)}
        env.pop("CODEX_HOME", None)
        env.pop("XDG_CONFIG_HOME", None)
        env.pop("T3CODE_HOME", None)

        # Before any install, --target auto exits 1 cleanly
        p_empty = subprocess.run(
            ["bash", str(REPO_ROOT / "verify-machine.sh"), "--target", "auto", "--skip-live", "--skip-tests"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert p_empty.returncode == 1

        # Install codex and opencode, then verify --target auto detects and probes both
        p_inst = subprocess.run(
            ["bash", str(REPO_ROOT / "install.sh"), "--target", "codex,opencode"],
            env=env,
            capture_output=True,
            text=True,
            timeout=45,
        )
        assert p_inst.returncode == 0, p_inst.stderr

        p_auto = subprocess.run(
            ["bash", str(REPO_ROOT / "verify-machine.sh"), "--target", "auto", "--skip-live", "--skip-tests"],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert p_auto.returncode == 0, p_auto.stderr
        assert "Fail-closed probe PASSED for codex." in p_auto.stdout
        assert "Fail-closed probe PASSED for opencode." in p_auto.stdout
        assert "ALL CHECKS PASSED for target(s): codex opencode" in p_auto.stdout


class TestNewTargetDispatchers:
    def test_codex_and_opencode_dispatchers_and_t3code_bridge(self, tmp_path):
        if REPO_ROOT is None:
            return
        fake_codex, rec_codex = _make_fake_cli(tmp_path, "codex")
        env_codex = {
            **os.environ,
            "CODEX_BIN": str(fake_codex),
            "HFY_MODELS_ENV": str(REPO_ROOT / "core" / "harness" / "models.codex.env"),
        }
        env_codex.pop("HFY_TIER_DEPTH", None)

        p_val = subprocess.run(
            ["bash", str(REPO_ROOT / "targets" / "codex" / "tier-dispatch.sh"), "validate-models"],
            env=env_codex,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert p_val.returncode == 0, p_val.stderr
        assert "Codex models validated" in p_val.stdout

        p_sc = subprocess.run(
            ["bash", str(REPO_ROOT / "targets" / "codex" / "tier-dispatch.sh"), "scout", "--cwd", str(tmp_path), "--", "map files"],
            env=env_codex,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert p_sc.returncode == 0, p_sc.stderr
        data_c = json.loads(rec_codex.read_text(encoding="utf-8"))
        assert data_c["depth"] == "1"
        assert data_c["role"] == "scout"
        assert "read-only" in data_c["argv"]

        p_rec = subprocess.run(
            ["bash", str(REPO_ROOT / "targets" / "codex" / "tier-dispatch.sh"), "scout", "--cwd", str(tmp_path), "--", "map"],
            env={**env_codex, "HFY_TIER_DEPTH": "1"},
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert p_rec.returncode == 3

        # OpenCode dispatcher
        fake_oc, rec_oc = _make_fake_cli(tmp_path, "opencode")
        env_oc = {
            **os.environ,
            "OPENCODE_BIN": str(fake_oc),
            "HFY_MODELS_ENV": str(REPO_ROOT / "core" / "harness" / "models.opencode.env"),
        }
        env_oc.pop("HFY_TIER_DEPTH", None)
        p_oc_val = subprocess.run(
            ["bash", str(REPO_ROOT / "targets" / "opencode" / "tier-dispatch.sh"), "validate-models"],
            env=env_oc,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert p_oc_val.returncode == 0, p_oc_val.stderr
        assert "OpenCode models validated" in p_oc_val.stdout

        p_oc_adv = subprocess.run(
            ["bash", str(REPO_ROOT / "targets" / "opencode" / "tier-dispatch.sh"), "advisor", "--checkpoint", "plan", "--cwd", str(tmp_path), "--", "audit"],
            env=env_oc,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert p_oc_adv.returncode == 0, p_oc_adv.stderr
        data_o = json.loads(rec_oc.read_text(encoding="utf-8"))
        assert data_o["depth"] == "1"
        assert data_o["role"] == "advisor"
        assert "run" in data_o["argv"]

        # T3 Code bridge
        p_t3 = subprocess.run(
            ["bash", str(REPO_ROOT / "targets" / "t3code" / "t3code-bridge.sh"), "mcp-hint", "https://t3.local/mcp"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert p_t3.returncode == 0, p_t3.stderr
        assert "claude mcp add" in p_t3.stdout
        assert "codex mcp add" in p_t3.stdout

        # OPENQODEX_BIN override and --timeout validation on codex & opencode dispatchers
        fake_oq = tmp_path / "fake_oq"
        fake_oq.write_text("#!/usr/bin/env python3\nimport sys\nprint('OQ:' + ' '.join(sys.argv[1:]))\n", encoding="utf-8")
        fake_oq.chmod(0o755)
        for script_rel, base_env in [
            ("targets/codex/tier-dispatch.sh", env_codex),
            ("targets/opencode/tier-dispatch.sh", env_oc),
        ]:
            p_oq = subprocess.run(
                ["bash", str(REPO_ROOT / script_rel), "openqodex-review", "--cwd", str(tmp_path), "--", "--agent"],
                env={**base_env, "OPENQODEX_BIN": str(fake_oq)},
                capture_output=True,
                text=True,
                timeout=15,
            )
            assert p_oq.returncode == 0, p_oq.stderr
            assert "OQ:review --agent" in p_oq.stdout

            p_bad_to = subprocess.run(
                ["bash", str(REPO_ROOT / script_rel), "scout", "--timeout", "0", "--cwd", str(tmp_path), "--", "hi"],
                env=base_env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            assert p_bad_to.returncode == 2
