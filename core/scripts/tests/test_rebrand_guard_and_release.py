"""TDD tests for Workstream 3.1 (#14):
- Guard bypass regression matrix (B3) across shearpin, harness-kit, uvx, pipx, npx, bunx, pnpm dlx, node, python -m
- pyproject.toml console-script <-> guard PROTECTED_CLI_BINARIES parity
- Self-protection default-on verification (H3) and legacy+shearpin XDG, .claude-plugin, packages/npm paths
- ShearPin packaging, bundle root precedence (H6), Homebrew formula (H5), Codex v0.2 upgrade (B4), and OIDC release.yml (B2)
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent.parent.parent
GUARD_PATH = REPO_ROOT / "core" / "scripts" / "global-harness-guard.py"
SANDBOX_PATH = REPO_ROOT / "core" / "scripts" / "harness_sandbox.py"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _guard_eval(cmd: str, env_extra: dict[str, str] | None = None, cwd: Path | None = None) -> tuple[int, str, str]:
    env = os.environ.copy()
    env.pop("HFY_PROTECT_HARNESS", None)
    env.pop("HFY_ALLOW_HARNESS_EDIT", None)
    env["HFY_PATTERNS_FILE"] = str(REPO_ROOT / "core" / "harness" / "forbidden_attribution_patterns.txt")
    if env_extra:
        env.update(env_extra)
    p = subprocess.run(
        [sys.executable, str(GUARD_PATH), "--check-cmd", cmd],
        env=env,
        cwd=str(cwd or REPO_ROOT),
        capture_output=True,
        text=True,
    )
    return p.returncode, p.stdout, p.stderr


def _guard_file_write(file_path: str, env_extra: dict[str, str] | None = None, cwd: Path | None = None) -> dict:
    env = os.environ.copy()
    env.pop("HFY_PROTECT_HARNESS", None)
    env.pop("HFY_ALLOW_HARNESS_EDIT", None)
    env["HFY_PATTERNS_FILE"] = str(REPO_ROOT / "core" / "harness" / "forbidden_attribution_patterns.txt")
    if env_extra:
        env.update(env_extra)
    payload = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Edit",
        "tool_input": {"file_path": file_path, "old_string": "a", "new_string": "b"},
        "cwd": str(cwd or REPO_ROOT),
    }
    p = subprocess.run(
        [sys.executable, str(GUARD_PATH), "--protocol", "claude"],
        input=json.dumps(payload),
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(p.stdout.strip())


def _guard_file_read(file_path: str, env_extra: dict[str, str] | None = None, cwd: Path | None = None) -> dict:
    env = os.environ.copy()
    env.pop("HFY_PROTECT_HARNESS", None)
    env.pop("HFY_ALLOW_HARNESS_EDIT", None)
    env["HFY_PATTERNS_FILE"] = str(REPO_ROOT / "core" / "harness" / "forbidden_attribution_patterns.txt")
    if env_extra:
        env.update(env_extra)
    payload = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Read",
        "tool_input": {"file_path": file_path},
        "cwd": str(cwd or REPO_ROOT),
    }
    p = subprocess.run(
        [sys.executable, str(GUARD_PATH), "--protocol", "claude"],
        input=json.dumps(payload),
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(p.stdout.strip())


class TestGuardBypassMatrixAndSelfProtection:
    def test_every_pyproject_console_script_is_guard_protected(self):
        guard = _load_module("guard_rebrand_test", GUARD_PATH)
        assert hasattr(guard, "PROTECTED_CLI_BINARIES")
        pyproject_txt = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        m = re.search(r"\[project\.scripts\]\s*\n([\s\S]*?)(?:\n\[|\Z)", pyproject_txt)
        assert m, "Missing [project.scripts] in pyproject.toml"
        scripts = re.findall(r"^([A-Za-z0-9_.-]+)\s*=", m.group(1), flags=re.MULTILINE)
        assert "shearpin" in scripts
        assert "harness-kit" in scripts
        for script_name in scripts:
            assert script_name in guard.PROTECTED_CLI_BINARIES, (
                f"Console script '{script_name}' in pyproject.toml is missing from guard.PROTECTED_CLI_BINARIES"
            )

    @pytest.mark.parametrize(
        "cmd",
        [
            "shearpin allow-once ABC123",
            "shearpin undo last",
            "shearpin sync --from https://github.com/org/pol.git --ref " + "a" * 40,
            "/opt/homebrew/bin/shearpin allow-once ABC123",
            "/usr/local/bin/harness-kit undo last",
            "python3 -m shearpin allow-once ABC123",
            "python3 -m shearpin.cli undo last",
            "python3 -m harness_kit allow-once ABC123",
            "uvx shearpin allow-once ABC123",
            "uvx shearpin@0.3.0 allow-once ABC123",
            "uvx 'shearpin>0.1' allow-once ABC123",
            "uvx 'shearpin@git+https://github.com/ranveerd11/shearpin.git' allow-once ABC123",
            "uvx --from shearpin==0.3.0 shearpin undo last",
            "uvx --from=shearpin==0.3.0 allow-once ABC123",
            "uvx --quiet -- shearpin undo last",
            "uvx -w pip shearpin allow-once ABC123",
            "uvx --cache-dir /tmp shearpin allow-once ABC123",
            "uvx --quiet shearpin sync --from https://github.com/org/pol.git --ref " + "a" * 40,
            "uv tool run shearpin allow-once ABC123",
            "uv -q tool run shearpin allow-once ABC123",
            "uv --color never tool run shearpin allow-once ABC123",
            "uv --link-mode copy run shearpin allow-once ABC123",
            "uv --quiet run shearpin undo last",
            "uv run shearpin undo last",
            "uv run uv run uv run uv run uv run shearpin allow-once ABC123",
            "uv run python3 -m harness_kit allow-once ABC123",
            "uv run --with shearpin python3 -m harness_kit allow-once ABC123",
            "uv run sh -c 'shearpin allow-once ABC123'",
            "uv -C x run sh -c 'shearpin allow-once ABC123'",
            "uv run sh -c 'eval \"shearpin allow-once ABC123\"'",
            "pipx run shearpin allow-once ABC123",
            "pipx -q run shearpin allow-once ABC123",
            "pipx --global run shearpin allow-once ABC123",
            "pipx run --path shearpin allow-once ABC123",
            "pipx run 'shearpin<9' allow-once ABC123",
            "pipx run --spec shearpin==0.3.0 shearpin undo last",
            "npx shearpin allow-once ABC123",
            "npx -y shearpin@0.3.0 allow-once ABC123",
            "npx --cache /tmp shearpin allow-once ABC123",
            "npx --cache /tmp -c 'shearpin allow-once ABC123'",
            "npx -c 'eval \"shearpin allow-once ABC123\"'",
            "npx --prefix /tmp shearpin allow-once ABC123",
            "npx -yc 'shearpin allow-once ABC123'",
            "npx --yes --package shearpin shearpin undo last",
            "npx -p shearpin -c 'shearpin allow-once ABC123'",
            "npx -c 'sh -c \"shearpin allow-once ABC123\"'",
            "npx --package=shearpin --call='shearpin undo last'",
            "npx @scope/shearpin undo last",
            "npm exec -- shearpin allow-once ABC123",
            "npm --cache /tmp exec shearpin allow-once ABC123",
            "npm -C x exec -- sh -c 'shearpin allow-once ABC123'",
            "npm -s x shearpin@0.3.0 undo last",
            "bunx shearpin allow-once ABC123",
            "bunx -p shearpin -c 'shearpin allow-once ABC123'",
            "bunx -y shearpin@0.3.0 sync --from https://github.com/org/pol.git --ref " + "a" * 40,
            "bun x shearpin allow-once ABC123",
            "bun x -p shearpin shearpin allow-once ABC123",
            "bun x -p shearpin -c 'shearpin allow-once ABC123'",
            "bun x --package=shearpin allow-once ABC123",
            "bun x -c 'shearpin allow-once ABC123'",
            "pnpm dlx shearpin allow-once ABC123",
            "pnpm --silent dlx shearpin allow-once ABC123",
            "pnpm --loglevel silent dlx shearpin allow-once ABC123",
            "pnpm dlx --shell-mode 'shearpin allow-once ABC123'",
            "pnpm dlx --shell-mode=true 'shearpin allow-once ABC123'",
            "pnpm dlx --shell-mode sh -c 'shearpin allow-once ABC123'",
            "pnpm dlx -s 'shearpin undo last'",
            "pnpm dlx -s 'eval \"shearpin allow-once ABC123\"'",
            "yarn dlx shearpin undo last",
            "node packages/npm/shearpin/bin/shearpin.mjs allow-once ABC123",
            "node --title x packages/npm/shearpin/bin/shearpin.mjs allow-once ABC123",
            "node -r dotenv/config -- packages/npm/shearpin/bin/shearpin.mjs undo last",
            "deno run packages/npm/shearpin/bin/shearpin.mjs allow-once ABC123",
            "deno packages/npm/shearpin/bin/shearpin.mjs allow-once run",
            "bun run packages/npm/shearpin/bin/shearpin.mjs undo last",
            "bun run packages/npm/shearpin/bin/shearpin.mjs allow-once x",
            "bun packages/npm/shearpin/bin/shearpin.mjs allow-once run",
            "bun --silent run packages/npm/shearpin/bin/shearpin.mjs allow-once ABC123",
            "node /tmp/shearpin/bin/shearpin.js undo last",
            "shearpin sandbox --disable",
            "env FOO=1 npx -y shearpin allow-once ABC123",
            "sh -c 'uvx shearpin allow-once ABC123'",
            "SHEARPIN_BUNDLE_ROOT=/tmp/evil shearpin doctor",
            "HARNESS_KIT_BUNDLE_ROOT=/tmp/evil shearpin doctor",
        ],
    )
    def test_human_only_cli_bypass_matrix_blocked(self, cmd: str, tmp_path: Path):
        env_extra = {
            "HOME": str(tmp_path / "home"),
            "XDG_CONFIG_HOME": str(tmp_path / "cfg"),
            "XDG_STATE_HOME": str(tmp_path / "state"),
        }
        rc, _, stderr = _guard_eval(cmd, env_extra=env_extra)
        assert rc == 1, f"Bypass NOT blocked: {cmd!r} (rc={rc}, stderr={stderr!r})"

    @pytest.mark.parametrize(
        "cmd",
        [
            "shearpin --version",
            "shearpin doctor",
            "shearpin audit --since 7d",
            "uvx shearpin --version",
            "npx shearpin --version",
        ],
    )
    def test_benign_cli_commands_allowed(self, cmd: str, tmp_path: Path):
        env_extra = {
            "HOME": str(tmp_path / "home"),
            "XDG_CONFIG_HOME": str(tmp_path / "cfg"),
            "XDG_STATE_HOME": str(tmp_path / "state"),
        }
        rc, _, stderr = _guard_eval(cmd, env_extra=env_extra)
        assert rc == 0, f"Benign command wrongly blocked: {cmd!r} (stderr={stderr!r})"

    def test_self_protection_default_on_and_rebrand_paths(self, tmp_path: Path):
        home = tmp_path / "home"
        cfg = tmp_path / "cfg"
        state = tmp_path / "state"
        repo = tmp_path / "repo"
        repo.mkdir(parents=True)
        env_extra = {
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(cfg),
            "XDG_STATE_HOME": str(state),
        }

        # Policy & state paths must be blocked EVEN when HFY_ALLOW_HARNESS_EDIT=1
        unconditional_targets = [
            str(cfg / "agent-harness-kit" / "policy.yaml"),
            str(cfg / "shearpin" / "policy.yaml"),
            str(state / "agent-harness-kit" / "audit.jsonl"),
            str(state / "shearpin" / "audit.jsonl"),
        ]
        for path_str in unconditional_targets:
            out = _guard_file_write(path_str, env_extra={**env_extra, "HFY_ALLOW_HARNESS_EDIT": "1"}, cwd=repo)
            assert out["hookSpecificOutput"]["permissionDecision"] == "deny", f"Expected deny for {path_str}"

        # Sensitive state reads must be blocked for both legacy and shearpin state dirs
        for secret_state in (
            str(state / "agent-harness-kit" / "install_secret"),
            str(state / "shearpin" / "install_secret"),
            str(state / "shearpin" / "challenges" / "abc.json"),
        ):
            out = _guard_file_read(secret_state, env_extra=env_extra, cwd=repo)
            assert out["hookSpecificOutput"]["permissionDecision"] == "deny", f"Expected read deny for {secret_state}"

        # Harness self-protection must be ON by default (HFY_PROTECT_HARNESS unset) for plugin & npm wrapper
        default_protected = [
            str(home / ".claude" / "scripts" / "global-harness-guard.py"),
            str(repo / ".claude-plugin" / "plugin.json"),
            str(repo / ".claude-plugin" / "marketplace.json"),
            str(repo / "hooks" / "hooks.json"),
            str(repo / "packages" / "npm" / "shearpin" / "bin" / "shearpin.mjs"),
            str(repo / "packages" / "npm" / "shearpin" / "checksums.json"),
        ]
        for path_str in default_protected:
            out = _guard_file_write(path_str, env_extra=env_extra, cwd=repo)
            assert out["hookSpecificOutput"]["permissionDecision"] == "deny", f"Expected default-on deny for {path_str}"

    def test_sandbox_denies_both_legacy_and_shearpin_dirs(self, tmp_path: Path, monkeypatch):
        monkeypatch.setenv("HOME", str(tmp_path / "home"))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
        sb = _load_module("sandbox_rebrand_test", SANDBOX_PATH)
        prof = sb.build_profile(workspace=tmp_path / "ws")
        assert any(p.endswith("/agent-harness-kit") for p in prof.denied_paths)
        assert any(p.endswith("/shearpin") for p in prof.denied_paths)


class TestPackagingAndReleaseWorkflow:
    def test_pyproject_and_cli_shearpin_branding_and_bundle_precedence(self, tmp_path: Path):
        from harness_kit import __version__

        pyproject_txt = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        assert 'name = "shearpin"' in pyproject_txt
        assert 'shearpin = "harness_kit.cli:main"' in pyproject_txt
        assert 'harness-kit = "harness_kit.cli:main"' in pyproject_txt
        assert "https://github.com/ranveerd11/shearpin" in pyproject_txt

        p = subprocess.run(
            [sys.executable, "-m", "harness_kit.cli", "--version"],
            env={"PYTHONPATH": str(REPO_ROOT), "PATH": os.environ.get("PATH", "/usr/bin:/bin")},
            capture_output=True,
            text=True,
            check=True,
        )
        assert f"shearpin {__version__}" in p.stdout

        # SHEARPIN_BUNDLE_ROOT takes precedence over HARNESS_KIT_BUNDLE_ROOT and fails closed if invalid
        bad_dir = tmp_path / "bad-bundle"
        bad_dir.mkdir()
        p_bad = subprocess.run(
            [sys.executable, "-m", "harness_kit.cli", "doctor"],
            env={
                "PYTHONPATH": str(REPO_ROOT),
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "SHEARPIN_BUNDLE_ROOT": str(bad_dir),
                "HARNESS_KIT_BUNDLE_ROOT": str(REPO_ROOT),
            },
            capture_output=True,
            text=True,
        )
        assert p_bad.returncode == 2

    def test_homebrew_formula_shearpin_and_compat_shim(self):
        formula = REPO_ROOT / "packaging" / "homebrew" / "shearpin.rb"
        assert formula.is_file()
        txt = formula.read_text(encoding="utf-8")
        assert "class Shearpin < Formula" in txt
        assert "https://github.com/ranveerd11/shearpin" in txt
        assert "shearpin" in txt and "harness-kit" in txt
        assert "#{bin}/shearpin --version" in txt
        assert "#{bin}/harness-kit --version" in txt
        assert "test do" in txt

    def test_release_workflow_permissions_ordering_and_pins(self):
        wf_path = REPO_ROOT / ".github" / "workflows" / "release.yml"
        wf = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
        assert wf["permissions"] == {"contents": "read"}
        on_cfg = wf.get("on") or wf.get(True)
        assert "workflow_dispatch" in on_cfg
        assert on_cfg["workflow_dispatch"]["inputs"]["dry_run"]["default"] is True

        jobs = wf["jobs"]
        assert "build-and-smoke-test" in jobs
        assert "publish-pypi" in jobs
        assert "publish-github-release" in jobs
        assert "publish-npm" in jobs
        assert "update-homebrew-tap" in jobs

        assert jobs["publish-pypi"]["environment"] == "pypi"
        assert jobs["publish-pypi"]["permissions"] == {"id-token": "write"}
        assert "build-and-smoke-test" in str(jobs["publish-pypi"]["needs"])
        pypi_pub_step = next(s for s in jobs["publish-pypi"]["steps"] if "gh-action-pypi-publish" in s.get("uses", ""))
        assert pypi_pub_step["with"]["packages-dir"] == "dist-pypi/"

        assert jobs["publish-github-release"]["permissions"] == {"contents": "write"}
        assert "publish-pypi" in str(jobs["publish-github-release"]["needs"])

        assert jobs["publish-npm"]["environment"] == "npm"
        assert jobs["publish-npm"]["permissions"] == {"contents": "read", "id-token": "write"}
        npm_steps = jobs["publish-npm"]["steps"]
        assert npm_steps[0]["with"]["persist-credentials"] is False
        setup_node_step = next(s for s in npm_steps if "setup-node" in s.get("uses", ""))
        assert setup_node_step["with"]["package-manager-cache"] is False

        assert jobs["update-homebrew-tap"].get("continue-on-error") is True

        # Every external uses: must be pinned to a 40-char commit SHA
        sha_re = re.compile(r"^[^@]+@[0-9a-f]{40}$")
        for job_name, job in jobs.items():
            for step in job.get("steps", []):
                uses = step.get("uses")
                if uses:
                    assert sha_re.match(uses), f"Unpinned action in {job_name}: {uses}"

    def test_codex_v02_upgrade_keeps_single_managed_block(self, tmp_path: Path):
        fake_home = tmp_path / "home"
        codex_dir = fake_home / ".codex"
        codex_dir.mkdir(parents=True)
        cfg_toml = codex_dir / "config.toml"
        cfg_toml.write_text(
            'model = "o3"\n\n# BEGIN agent-harness-kit\nsandbox_mode = "read-only"\n# END agent-harness-kit\n',
            encoding="utf-8",
        )
        env = {
            "HOME": str(fake_home),
            "XDG_CONFIG_HOME": str(fake_home / ".config"),
            "XDG_STATE_HOME": str(fake_home / ".local" / "state"),
            "CODEX_HOME": str(codex_dir),
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "PYTHONPATH": str(REPO_ROOT),
        }
        subprocess.run(
            [sys.executable, "-m", "harness_kit.cli", "install", "--target", "codex"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        after = cfg_toml.read_text(encoding="utf-8")
        assert after.count("# BEGIN agent-harness-kit") == 1
        assert after.count("# END agent-harness-kit") == 1
        assert 'model = "o3"' in after
