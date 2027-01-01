"""TDD tests for Sprint 2 Workstream 2.3: Lightweight Working-Tree Checkpoints & Rollback (harness-kit undo).

Covers Advisor B5 & testing blind spots:
- Lossless restoration of tracked edits, deleted files, and newly created untracked files
- Zero pollution of user repo .git/ history, refs, stash, or objects
- Secret-path exclusion (.env.local, id_rsa) so secrets never copy into XDG_STATE_HOME
- Symlink escape protection (outside-workspace symlinks skipped; restore never follows symlinks)
- Hostile .git/config (core.fsmonitor, core.hooksPath, smudge/clean filters) NEVER executes
- Size and file-count bounds skip cleanly with warning instead of corrupting repo
- Automatic pre-undo safety snapshot before restoring + --dry-run preview + retention pruning
- Audit log recording (UNDO) + human-only CLI checks (Windows / agent env fail-closed)
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
SCRIPTS_DIR = TESTS_DIR.parent
REPO_ROOT = SCRIPTS_DIR.parent.parent
UNDO_PATH = SCRIPTS_DIR / "harness_undo.py"
AUDIT_PATH = SCRIPTS_DIR / "harness_audit.py"


def load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
    }
    subprocess.run(["git", "init", "-q"], cwd=repo, env=env, check=True)
    (repo / "tracked.txt").write_text("v1 tracked\n", encoding="utf-8")
    (repo / "keep.txt").write_text("keep me\n", encoding="utf-8")
    subprocess.run(["git", "add", "tracked.txt", "keep.txt"], cwd=repo, env=env, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, env=env, check=True)


@pytest.fixture
def undo_env(tmp_path, monkeypatch):
    home = tmp_path / "home"
    xdg_cfg = tmp_path / "xdg_config"
    xdg_state = tmp_path / "xdg_state"
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    for d in (home, xdg_cfg, xdg_state, outside):
        d.mkdir(parents=True, exist_ok=True)
    _init_git_repo(repo)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg_cfg))
    monkeypatch.setenv("XDG_STATE_HOME", str(xdg_state))
    monkeypatch.delenv("HFY_TIER_ROLE", raising=False)
    monkeypatch.delenv("CLAUDECODE", raising=False)
    return {"home": home, "xdg_cfg": xdg_cfg, "xdg_state": xdg_state, "repo": repo, "outside": outside}


class TestSnapshotAndRestoreLossless:
    def test_snapshot_and_undo_restores_tracked_edits_deletions_and_untracked_without_touching_git(self, undo_env):
        undo = load_mod("undo_mod_1", UNDO_PATH)
        audit = load_mod("audit_undo_1", AUDIT_PATH)
        assert undo.ACTIVE is True

        repo = undo_env["repo"]
        # Pre-snapshot state: edited tracked file + untracked file
        (repo / "tracked.txt").write_text("v2 edited before snapshot\n", encoding="utf-8")
        (repo / "untracked_before.txt").write_text("created before snapshot\n", encoding="utf-8")

        head_before = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, check=True).stdout.strip()
        stash_before = subprocess.run(["git", "stash", "list"], cwd=repo, capture_output=True, text=True, check=True).stdout.strip()

        snap = undo.create_snapshot(repo, label="pre-refactor")
        assert snap is not None
        assert snap["label"] == "pre-refactor"
        assert snap["file_count"] >= 3

        # Mutate aggressively after snapshot: overwrite tracked, delete keep.txt, delete untracked_before, add junk
        (repo / "tracked.txt").write_text("CORRUPTED BY AGENT\n", encoding="utf-8")
        (repo / "keep.txt").unlink()
        (repo / "untracked_before.txt").unlink()
        (repo / "agent_junk.txt").write_text("junk\n", encoding="utf-8")

        # Dry-run does not modify workspace
        dry = undo.restore_snapshot(repo, snapshot_id="last", dry_run=True, require_tty=False)
        assert dry["dry_run"] is True
        assert (repo / "tracked.txt").read_text(encoding="utf-8") == "CORRUPTED BY AGENT\n"

        # Real restore restores exact pre-snapshot state AND takes an automatic pre-undo snapshot
        res = undo.restore_snapshot(repo, snapshot_id="last", dry_run=False, require_tty=False)
        assert res["pre_undo_snapshot_id"] is not None
        assert (repo / "tracked.txt").read_text(encoding="utf-8") == "v2 edited before snapshot\n"
        assert (repo / "keep.txt").read_text(encoding="utf-8") == "keep me\n"
        assert (repo / "untracked_before.txt").read_text(encoding="utf-8") == "created before snapshot\n"
        assert not (repo / "agent_junk.txt").exists()

        # User repo git history and stash completely untouched
        head_after = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, check=True).stdout.strip()
        stash_after = subprocess.run(["git", "stash", "list"], cwd=repo, capture_output=True, text=True, check=True).stdout.strip()
        assert head_before == head_after
        assert stash_before == stash_after

        # Audit log recorded UNDO with valid chain
        audit_file = undo_env["xdg_state"] / "agent-harness-kit" / "audit.jsonl"
        entries = [json.loads(l) for l in audit_file.read_text(encoding="utf-8").splitlines() if l.strip()]
        assert any(e["event"] == "UNDO" and e["decision"] == "allow" for e in entries)
        valid, report = audit.verify_audit_chain(audit_file)
        assert valid is True and report["errors"] == []


class TestUndoSecurityHardening:
    def test_secrets_excluded_from_snapshot_and_untouched_on_restore(self, undo_env):
        undo = load_mod("undo_mod_sec", UNDO_PATH)
        repo = undo_env["repo"]
        secret_file = repo / ".env.local"
        secret_file.write_text("DATABASE_URL=postgres://secret:pass@db/prod\n", encoding="utf-8")

        snap = undo.create_snapshot(repo, label="with-secret")
        assert snap is not None
        assert snap["excluded_secrets"] >= 1
        assert ".env.local" not in snap["files"]

        # Verify secret plaintext does not exist anywhere in snapshot metadata
        snap_root = undo_env["xdg_state"] / "agent-harness-kit" / "snapshots"
        assert (os.lstat(snap_root).st_mode & 0o077) == 0
        for p in snap_root.rglob("*.json"):
            assert "DATABASE_URL" not in p.read_text(encoding="utf-8", errors="ignore")

        # Undo must NEVER delete untracked secret files
        (repo / "tracked.txt").write_text("changed\n", encoding="utf-8")
        undo.restore_snapshot(repo, snapshot_id=snap["id"], require_tty=False)
        assert secret_file.is_file()
        assert "DATABASE_URL" in secret_file.read_text(encoding="utf-8")

    def test_hostile_git_config_and_symlink_escape_do_not_execute_or_escape(self, undo_env):
        undo = load_mod("undo_mod_hostile", UNDO_PATH)
        repo = undo_env["repo"]
        outside = undo_env["outside"]
        marker = outside / "pwned_by_git_config"
        outside_secret = outside / "outside_file.txt"
        outside_secret.write_text("OUTSIDE_DATA", encoding="utf-8")

        # Plant hostile .git/config with fsmonitor, hooksPath, and clean/smudge filters
        git_cfg = repo / ".git" / "config"
        git_cfg.write_text(
            git_cfg.read_text(encoding="utf-8")
            + f'\n[core]\n\tfsmonitor = "touch {marker}"\n\thooksPath = {outside}\n'
            + f'[filter "evil"]\n\tclean = touch {marker}\n\tsmudge = touch {marker}\n',
            encoding="utf-8",
        )
        (repo / ".gitattributes").write_text("* filter=evil\n", encoding="utf-8")
        (repo / "escape_link").symlink_to(outside_secret)

        snap = undo.create_snapshot(repo, label="hostile-repo")
        assert snap is not None
        assert not marker.exists(), "Hostile .git/config executed during snapshot!"
        assert "escape_link" not in snap["files"]

        undo.restore_snapshot(repo, snapshot_id=snap["id"], require_tty=False)
        assert not marker.exists(), "Hostile .git/config executed during restore!"
        assert outside_secret.read_text(encoding="utf-8") == "OUTSIDE_DATA"

    def test_size_bounds_and_retention_pruning(self, undo_env):
        undo = load_mod("undo_mod_bounds", UNDO_PATH)
        repo = undo_env["repo"]
        (repo / "big.bin").write_bytes(b"X" * 2048)

        # Exceeding max_bytes skips snapshot cleanly without raising or corrupting repo
        skipped = undo.create_snapshot(repo, label="too-big", max_bytes=1024)
        assert skipped is None

        # Retention pruning keeps max_snapshots newest entries
        (repo / "big.bin").unlink()
        for i in range(5):
            (repo / "tracked.txt").write_text(f"iter-{i}\n", encoding="utf-8")
            assert undo.create_snapshot(repo, label=f"s{i}", max_snapshots=3) is not None
        listed = undo.list_snapshots(repo)
        assert len(listed) <= 3

    def test_cli_blocks_agent_env_and_windows(self, undo_env, monkeypatch):
        undo = load_mod("undo_mod_cli", UNDO_PATH)
        monkeypatch.setenv("HFY_TIER_ROLE", "builder")
        assert undo.cli_main(["undo", "last", "--repo", str(undo_env["repo"])]) != 0
        monkeypatch.delenv("HFY_TIER_ROLE", raising=False)

        monkeypatch.setattr(sys, "platform", "win32")
        assert undo.cli_main(["snapshot", "--repo", str(undo_env["repo"])]) != 0
