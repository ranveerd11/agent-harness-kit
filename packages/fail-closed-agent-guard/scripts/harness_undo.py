#!/usr/bin/env python3
"""Lightweight working-tree checkpoints and rollback (Sprint 2 Workstream 2.3).

Design & security invariants (Checkpoint 1 Advisor B5):
- Uses an isolated shadow Git object store under 0700
  $XDG_STATE_HOME/agent-harness-kit/snapshots/<repo-hash>/objects.git so the
  user's real .git/ history, refs, stash, and objects are never modified.
- Runs shadow git via hash-object --no-filters + update-index + write-tree with
  scrubbed GIT_* env vars, GIT_CONFIG_NOSYSTEM=1, GIT_CONFIG_GLOBAL=/dev/null,
  core.hooksPath=/dev/null, and core.fsmonitor=false so hostile repo .git/config
  or .gitattributes filters never execute.
- Excludes secret files (.env, .env.local, private keys, .netrc, etc.) so secrets
  never leak into XDG_STATE_HOME and are never deleted during undo.
- Skips submodules and symlinks escaping the workspace, enforces file-count and
  byte bounds, takes an automatic pre-undo safety snapshot, and logs UNDO to the
  hash-chained audit log.

Zero external Python runtime dependencies (stdlib only, Python >= 3.9).
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Optional

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

HARNESS_SCHEMA_VERSION = "1.2.0"
ACTIVE = True

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if not sys.path or sys.path[0] != _SCRIPT_DIR:
    sys.path.insert(0, _SCRIPT_DIR)

DEFAULT_MAX_SNAPSHOTS = 20
DEFAULT_MAX_AGE_DAYS = 7
DEFAULT_MAX_FILES = 5000
DEFAULT_MAX_BYTES = 50 * 1024 * 1024

SAFE_ENV_FILENAMES = frozenset(
    {".env.example", ".env.sample", ".env.template", ".env.test", ".env.dist"}
)
SENSITIVE_FILENAMES = frozenset(
    {
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "oauth_creds.json",
        "antigravity-oauth-token",
        ".netrc",
        ".npmrc",
        ".pypirc",
    }
)
SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx")
SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", ".mypy_cache"})
AGENT_ENV_MARKERS = (
    "HFY_TIER_ROLE",
    "CLAUDECODE",
    "CODEX_CI",
    "OPENCODE_SESSION",
    "GROK_AGENT",
    "ANTIGRAVITY_AGENT",
)


class UndoError(RuntimeError):
    """Raised when snapshot or undo operations fail closed."""


def _import_audit_mod() -> Any:
    cand = Path(__file__).resolve().parent / "harness_audit.py"
    if not cand.is_file():
        raise UndoError(f"Required sibling harness_audit.py missing: {cand}")
    spec = importlib.util.spec_from_file_location("_harness_undo_audit", cand)
    if not spec or not spec.loader:
        raise UndoError("Unable to load harness_audit.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    if getattr(mod, "HARNESS_SCHEMA_VERSION", None) != HARNESS_SCHEMA_VERSION:
        raise UndoError("harness_audit.py schema version mismatch")
    return mod


def _state_root(explicit: Optional[str | Path] = None) -> Path:
    if explicit is not None:
        return Path(explicit).expanduser().resolve(strict=False)
    return _import_audit_mod().resolve_state_dir()


def _canonical_repo(repo_root: str | Path) -> Path:
    return Path(os.path.realpath(os.path.expanduser(str(repo_root))))


def _repo_bucket_dir(repo_root: Path, *, state_root: Optional[str | Path] = None, create: bool = True) -> Path:
    sroot = _state_root(state_root)
    audit_mod = _import_audit_mod()
    snaps_root = audit_mod.ensure_secure_state_subdir("snapshots", state_root=sroot, create=create)
    repo_hash = hashlib.sha256(str(repo_root).encode("utf-8")).hexdigest()[:16]
    bucket = snaps_root / repo_hash
    if bucket.is_symlink():
        raise OSError(f"Refusing symlinked snapshot bucket: {bucket}")
    if create:
        audit_mod._ensure_secure_dir(bucket)
    return bucket


def _clean_git_env(shadow_git_dir: Path, index_file: Optional[Path] = None) -> dict[str, str]:
    env: dict[str, str] = {}
    for k, v in os.environ.items():
        if k.startswith("GIT_"):
            continue
        env[k] = v
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_DIR"] = str(shadow_git_dir)
    if index_file is not None:
        env["GIT_INDEX_FILE"] = str(index_file)
    return env


def _run_shadow_git(
    args: list[str],
    *,
    shadow_git_dir: Path,
    index_file: Optional[Path] = None,
    input_bytes: Optional[bytes] = None,
) -> subprocess.CompletedProcess[bytes]:
    hardened_prefix = [
        "git",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.autocrlf=false",
        "-c",
        "filter.lfs.smudge=",
        "-c",
        "filter.lfs.clean=",
        "-c",
        "protocol.file.allow=never",
    ]
    return subprocess.run(
        hardened_prefix + args,
        env=_clean_git_env(shadow_git_dir, index_file),
        input=input_bytes,
        capture_output=True,
        check=True,
    )


def _ensure_shadow_repo(bucket: Path) -> Path:
    git_dir = bucket / "objects.git"
    if git_dir.is_symlink():
        raise OSError(f"Refusing symlinked shadow git dir: {git_dir}")
    if not (git_dir / "HEAD").is_file():
        git_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(git_dir, 0o700)
        _run_shadow_git(["init", "--bare", "-q", str(git_dir)], shadow_git_dir=git_dir)
    return git_dir


def _acquire_lock(lock_path: Path) -> int:
    if fcntl is None:
        raise UndoError("File locking (fcntl) unavailable on this platform; failing closed.")
    if lock_path.is_symlink():
        raise OSError(f"Refusing symlinked lock file: {lock_path}")
    flags = os.O_CREAT | os.O_RDWR
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(lock_path), flags, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
    except Exception:
        os.close(fd)
        raise
    return fd


def _release_lock(fd: int) -> None:
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _is_secret_relpath(rel_posix: str) -> bool:
    parts = Path(rel_posix).parts
    if not parts:
        return False
    name = parts[-1]
    if name in SENSITIVE_FILENAMES:
        return True
    if (name == ".env" or name.startswith(".env.")) and name not in SAFE_ENV_FILENAMES:
        return True
    if any(name.lower().endswith(sfx) for sfx in SENSITIVE_SUFFIXES):
        return True
    if any(p in {".ssh", ".aws", ".gnupg", ".kube"} for p in parts[:-1]):
        return True
    return False


def _validate_safe_relpath(rel_posix: str) -> None:
    if not rel_posix or rel_posix.startswith("/") or "\\" in rel_posix:
        raise UndoError(f"Unsafe snapshot path rejected: {rel_posix!r}")
    parts = Path(rel_posix).parts
    if any(p in {"", ".", "..", ".git"} for p in parts):
        raise UndoError(f"Path traversal or .git target rejected: {rel_posix!r}")


def _collect_workspace_files(
    repo_root: Path,
    *,
    max_files: int = DEFAULT_MAX_FILES,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> tuple[Optional[list[tuple[str, Path, bool]]], int, int, Optional[str]]:
    """Walk workspace collecting non-secret regular files within bounds, skipping submodules & escaping symlinks."""
    collected: list[tuple[str, Path, bool]] = []
    total_bytes = 0
    excluded_secrets = 0
    repo_real = os.path.realpath(str(repo_root))

    for cur_root, dirs, files in os.walk(repo_root, topdown=True, followlinks=False):
        cur_path = Path(cur_root)
        # Filter out skipped dirs, symlinks, and nested git repos (submodules)
        kept_dirs: list[str] = []
        for d in sorted(dirs):
            if d in SKIP_DIRS:
                continue
            dp = cur_path / d
            if dp.is_symlink():
                continue
            if (dp / ".git").exists():
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs

        for fname in sorted(files):
            fp = cur_path / fname
            try:
                st = os.lstat(fp)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                # Skip all symlinks pointing outside workspace; for safety skip symlinks in general
                target_real = os.path.realpath(str(fp))
                if not (target_real == repo_real or target_real.startswith(repo_real + os.sep)):
                    continue
                continue
            if not stat.S_ISREG(st.st_mode):
                continue

            rel = fp.relative_to(repo_root).as_posix()
            if _is_secret_relpath(rel):
                excluded_secrets += 1
                continue

            if len(collected) + 1 > max_files:
                return None, total_bytes, excluded_secrets, f"file count exceeded bound ({max_files})"
            if total_bytes + st.st_size > max_bytes:
                return None, total_bytes, excluded_secrets, f"workspace size exceeded bound ({max_bytes} bytes)"

            is_exec = bool(st.st_mode & 0o111)
            collected.append((rel, fp, is_exec))
            total_bytes += st.st_size

    return collected, total_bytes, excluded_secrets, None


def _load_index(bucket: Path) -> list[dict[str, Any]]:
    idx_path = bucket / "index.json"
    if not idx_path.is_file() or idx_path.is_symlink():
        return []
    try:
        raw = json.loads(idx_path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, list) else []
    except Exception:
        return []


def _save_index(bucket: Path, entries: list[dict[str, Any]]) -> None:
    idx_path = bucket / "index.json"
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-idx-", dir=str(bucket))
    try:
        os.chmod(tmp_name, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(entries, fh, indent=2)
            fh.write("\n")
        os.replace(tmp_name, idx_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _record_undo_audit(*, decision: str, rule_id: str, repo_root: str, raw_command: str, state_root: Optional[Path] = None) -> None:
    try:
        audit_mod = _import_audit_mod()
        audit_file = str(state_root / "audit.jsonl") if state_root is not None else None
        audit_mod.record_audit_event(
            event="UNDO",
            harness="cli",
            repo_root=repo_root,
            session_id=os.environ.get("HFY_SESSION_ID", ""),
            tier_role=os.environ.get("HFY_TIER_ROLE", ""),
            tool_name="harness-kit.undo",
            raw_command=raw_command,
            decision=decision,
            rule_id=rule_id,
            latency_ms=0.0,
            audit_file=audit_file,
        )
    except Exception:
        pass


def _prune_entries(entries: list[dict[str, Any]], *, max_snapshots: int, max_age_days: int, now_ts: float) -> list[dict[str, Any]]:
    cutoff = now_ts - (max(1, int(max_age_days)) * 86400.0)
    kept = [e for e in entries if float(e.get("created_at", now_ts)) >= cutoff]
    if len(kept) > max(1, int(max_snapshots)):
        kept = kept[-max(1, int(max_snapshots)) :]
    return kept


def create_snapshot(
    repo_root: str | Path,
    *,
    label: str = "manual",
    max_snapshots: int = DEFAULT_MAX_SNAPSHOTS,
    max_age_days: int = DEFAULT_MAX_AGE_DAYS,
    max_files: int = DEFAULT_MAX_FILES,
    max_bytes: int = DEFAULT_MAX_BYTES,
    state_root: Optional[str | Path] = None,
) -> Optional[dict[str, Any]]:
    """Capture a working-tree snapshot into the isolated shadow Git object store."""
    if sys.platform == "win32":
        raise UndoError("harness-kit undo/snapshot is unsupported on Windows; failing closed.")

    repo = _canonical_repo(repo_root)
    if not repo.is_dir():
        raise UndoError(f"Repository path does not exist: {repo}")

    files, total_bytes, excluded_secrets, skip_reason = _collect_workspace_files(
        repo, max_files=max_files, max_bytes=max_bytes
    )
    if skip_reason is not None or files is None:
        sys.stderr.write(f"Warning: snapshot skipped for '{repo}': {skip_reason}\n")
        return None

    bucket = _repo_bucket_dir(repo, state_root=state_root, create=True)
    lock_fd = _acquire_lock(bucket / ".lock")
    try:
        shadow_git = _ensure_shadow_repo(bucket)
        fd, tmp_idx_name = tempfile.mkstemp(prefix="shadow-idx-", dir=str(bucket))
        os.close(fd)
        os.unlink(tmp_idx_name)
        tmp_idx = Path(tmp_idx_name)
        try:
            index_lines: list[str] = []
            rel_list: list[str] = []
            for rel, fpath, is_exec in files:
                data = fpath.read_bytes()
                res = _run_shadow_git(
                    ["hash-object", "-w", "--no-filters", "--stdin"],
                    shadow_git_dir=shadow_git,
                    input_bytes=data,
                )
                oid = res.stdout.decode("ascii").strip()
                mode = "100755" if is_exec else "100644"
                index_lines.append(f"{mode} {oid}\t{rel}")
                rel_list.append(rel)

            if index_lines:
                _run_shadow_git(
                    ["update-index", "--index-info"],
                    shadow_git_dir=shadow_git,
                    index_file=tmp_idx,
                    input_bytes=("\n".join(index_lines) + "\n").encode("utf-8"),
                )
                tree_res = _run_shadow_git(["write-tree"], shadow_git_dir=shadow_git, index_file=tmp_idx)
                tree_sha = tree_res.stdout.decode("ascii").strip()
            else:
                tree_res = _run_shadow_git(["hash-object", "-t", "tree", "-w", "--stdin"], shadow_git_dir=shadow_git, input_bytes=b"")
                tree_sha = tree_res.stdout.decode("ascii").strip()
        finally:
            tmp_idx.unlink(missing_ok=True)

        now_ts = time.time()
        snap_id = f"snap-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}"
        entry: dict[str, Any] = {
            "id": snap_id,
            "tree_sha": tree_sha,
            "repo_root": str(repo),
            "label": label[:64],
            "created_at": now_ts,
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "file_count": len(rel_list),
            "total_bytes": total_bytes,
            "excluded_secrets": excluded_secrets,
            "files": rel_list,
        }
        entries = _load_index(bucket)
        entries.append(entry)
        entries = _prune_entries(entries, max_snapshots=max_snapshots, max_age_days=max_age_days, now_ts=now_ts)
        _save_index(bucket, entries)
        return entry
    finally:
        _release_lock(lock_fd)


def list_snapshots(repo_root: str | Path, *, state_root: Optional[str | Path] = None) -> list[dict[str, Any]]:
    repo = _canonical_repo(repo_root)
    bucket = _repo_bucket_dir(repo, state_root=state_root, create=False)
    if not bucket.exists():
        return []
    return _load_index(bucket)


def prune_snapshots(
    repo_root: str | Path,
    *,
    max_snapshots: int = DEFAULT_MAX_SNAPSHOTS,
    max_age_days: int = DEFAULT_MAX_AGE_DAYS,
    state_root: Optional[str | Path] = None,
) -> int:
    repo = _canonical_repo(repo_root)
    bucket = _repo_bucket_dir(repo, state_root=state_root, create=False)
    if not bucket.exists():
        return 0
    lock_fd = _acquire_lock(bucket / ".lock")
    try:
        entries = _load_index(bucket)
        pruned = _prune_entries(entries, max_snapshots=max_snapshots, max_age_days=max_age_days, now_ts=time.time())
        removed = len(entries) - len(pruned)
        _save_index(bucket, pruned)
        return removed
    finally:
        _release_lock(lock_fd)


def _read_tree_entries(shadow_git: Path, tree_sha: str) -> list[tuple[str, str, str]]:
    """Return list of (mode, oid, rel_path) from shadow tree."""
    res = _run_shadow_git(["ls-tree", "-r", "-z", tree_sha], shadow_git_dir=shadow_git)
    out: list[tuple[str, str, str]] = []
    for raw_rec in res.stdout.split(b"\0"):
        if not raw_rec:
            continue
        meta, path_b = raw_rec.split(b"\t", 1)
        parts = meta.decode("ascii").split()
        mode, obj_type, oid = parts[0], parts[1], parts[2]
        if obj_type != "blob":
            continue
        rel = path_b.decode("utf-8")
        _validate_safe_relpath(rel)
        out.append((mode, oid, rel))
    return out


def restore_snapshot(
    repo_root: str | Path,
    *,
    snapshot_id: str = "last",
    dry_run: bool = False,
    require_tty: bool = True,
    max_snapshots: int = DEFAULT_MAX_SNAPSHOTS,
    max_age_days: int = DEFAULT_MAX_AGE_DAYS,
    state_root: Optional[str | Path] = None,
) -> dict[str, Any]:
    """Restore workspace to a captured snapshot, taking an automatic pre-undo safety snapshot first."""
    if sys.platform == "win32":
        raise UndoError("harness-kit undo is unsupported on Windows; failing closed.")

    if require_tty:
        for env_key in AGENT_ENV_MARKERS:
            if os.environ.get(env_key, "").strip():
                raise UndoError(f"Refusing undo inside agent environment ({env_key} is set).")
        if not sys.stdin.isatty():
            try:
                with open("/dev/tty", "r", encoding="utf-8"):
                    pass
            except OSError:
                raise UndoError("Interactive controlling terminal (/dev/tty) is required for 'harness-kit undo'.")

    repo = _canonical_repo(repo_root)
    bucket = _repo_bucket_dir(repo, state_root=state_root, create=False)
    if not bucket.exists():
        raise UndoError(f"No snapshots found for repository '{repo}'.")

    entries = _load_index(bucket)
    if not entries:
        raise UndoError(f"No snapshots found for repository '{repo}'.")

    if snapshot_id in {"last", "latest", ""}:
        target = entries[-1]
    else:
        matches = [e for e in entries if e.get("id") == snapshot_id]
        if not matches:
            raise UndoError(f"Snapshot '{snapshot_id}' not found.")
        target = matches[0]

    shadow_git = _ensure_shadow_repo(bucket)
    tree_entries = _read_tree_entries(shadow_git, str(target["tree_sha"]))
    target_paths = {rel for _, _, rel in tree_entries}

    current_files, _, _, _ = _collect_workspace_files(repo, max_files=100000, max_bytes=2 * 1024 * 1024 * 1024)
    current_paths = {rel for rel, _, _ in (current_files or [])}
    to_remove = sorted(current_paths - target_paths)
    to_restore = sorted(target_paths)

    if dry_run:
        return {
            "dry_run": True,
            "snapshot_id": target["id"],
            "restore_count": len(to_restore),
            "remove_count": len(to_remove),
            "files_to_remove": to_remove,
            "pre_undo_snapshot_id": None,
        }

    # Take automatic pre-undo safety snapshot BEFORE mutating workspace
    pre_snap = create_snapshot(
        repo,
        label="pre-undo",
        max_snapshots=max_snapshots,
        max_age_days=max_age_days,
        state_root=state_root,
    )
    pre_snap_id = pre_snap["id"] if pre_snap else None

    repo_real = os.path.realpath(str(repo))
    # Restore files atomically, rejecting any symlink traversal inside target workspace
    for mode, oid, rel in tree_entries:
        _validate_safe_relpath(rel)
        dest = repo / rel
        # Verify no ancestor inside repo is a symlink
        curr = repo
        for part in Path(rel).parts[:-1]:
            curr = curr / part
            if curr.is_symlink():
                raise UndoError(f"Refusing to traverse symlinked directory during restore: {curr}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.is_symlink():
            dest.unlink()
        dest_real = os.path.realpath(str(dest.parent))
        if not (dest_real == repo_real or dest_real.startswith(repo_real + os.sep)):
            raise UndoError(f"Restore destination escapes workspace: {dest}")

        blob = _run_shadow_git(["cat-file", "blob", oid], shadow_git_dir=shadow_git).stdout
        fd, tmp_name = tempfile.mkstemp(prefix=".harness-undo-", dir=str(dest.parent))
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(blob)
            os.chmod(tmp_name, 0o755 if mode == "100755" else 0o644)
            os.replace(tmp_name, dest)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    # Remove non-secret, non-git files created after snapshot
    for rel in to_remove:
        if _is_secret_relpath(rel):
            continue
        p = repo / rel
        if p.exists() and not p.is_symlink() and p.is_file():
            p.unlink()

    _record_undo_audit(
        decision="allow",
        rule_id="core.undo.restore",
        repo_root=str(repo),
        raw_command=f"harness-kit undo {target['id']}",
        state_root=_state_root(state_root),
    )
    return {
        "dry_run": False,
        "snapshot_id": target["id"],
        "restore_count": len(to_restore),
        "remove_count": len(to_remove),
        "pre_undo_snapshot_id": pre_snap_id,
    }


def maybe_capture_pre_mutation_snapshot(
    *,
    repo_root: str,
    tool_name: str,
    command: str = "",
    file_path: str = "",
    max_snapshots: int = DEFAULT_MAX_SNAPSHOTS,
    max_age_days: int = DEFAULT_MAX_AGE_DAYS,
    max_bytes: int = DEFAULT_MAX_BYTES,
    state_root: Optional[str] = None,
) -> Optional[str]:
    """Opt-in pre-mutation hook helper (called only when policy undo.auto_snapshot=True)."""
    if sys.platform == "win32":
        return None
    snap = create_snapshot(
        repo_root,
        label=f"auto:{tool_name[:24]}",
        max_snapshots=max_snapshots,
        max_age_days=max_age_days,
        max_bytes=max_bytes,
        state_root=state_root,
    )
    return snap["id"] if snap else None


def cli_main(argv: list[str] | None = None) -> int:
    if sys.platform == "win32":
        sys.stderr.write("Error: harness-kit undo/snapshot is unsupported on Windows; failing closed.\n")
        return 2

    parser = argparse.ArgumentParser(prog="harness-kit", description="Working-tree checkpoint and rollback manager.")
    sub = parser.add_subparsers(dest="action")

    p_snap = sub.add_parser("snapshot", help="Capture a lightweight working-tree snapshot.")
    p_snap.add_argument("--label", default="manual", help="Optional snapshot label.")
    p_snap.add_argument("--repo", default=".", help="Repository path (default: '.').")

    p_undo = sub.add_parser("undo", help="Restore workspace to a prior snapshot (human TTY only).")
    p_undo.add_argument("snapshot_id", nargs="?", default="last", help="Snapshot ID or 'last' (default: last).")
    p_undo.add_argument("--dry-run", action="store_true", help="Preview files restored/removed without modifying workspace.")
    p_undo.add_argument("--repo", default=".", help="Repository path (default: '.').")

    p_snaps = sub.add_parser("snapshots", help="List or prune working-tree snapshots.")
    p_snaps.add_argument("subaction", choices=("list", "prune"), help="Action: list or prune.")
    p_snaps.add_argument("--repo", default=".", help="Repository path (default: '.').")
    p_snaps.add_argument("--max-count", type=int, default=DEFAULT_MAX_SNAPSHOTS)
    p_snaps.add_argument("--max-age-days", type=int, default=DEFAULT_MAX_AGE_DAYS)
    p_snaps.add_argument("--format", choices=("table", "json"), default="table")

    ns = parser.parse_args(argv)
    if not ns.action:
        parser.print_help()
        return 0

    try:
        if ns.action == "snapshot":
            snap = create_snapshot(ns.repo, label=ns.label)
            if snap is None:
                return 1
            sys.stdout.write(
                f"Snapshot {snap['id']} created ({snap['file_count']} files, {snap['total_bytes']} bytes, "
                f"{snap['excluded_secrets']} secret(s) excluded).\n"
            )
            return 0

        if ns.action == "undo":
            res = restore_snapshot(ns.repo, snapshot_id=ns.snapshot_id, dry_run=ns.dry_run, require_tty=True)
            if res["dry_run"]:
                sys.stdout.write(
                    f"[DRY-RUN] Would restore {res['restore_count']} files and remove {res['remove_count']} files "
                    f"from snapshot {res['snapshot_id']}.\n"
                )
            else:
                sys.stdout.write(
                    f"Restored snapshot {res['snapshot_id']} ({res['restore_count']} files restored, "
                    f"{res['remove_count']} removed; pre-undo backup: {res['pre_undo_snapshot_id']}).\n"
                )
            return 0

        if ns.action == "snapshots":
            if ns.subaction == "list":
                items = list_snapshots(ns.repo)
                if ns.format == "json":
                    sys.stdout.write(json.dumps(items, indent=2) + "\n")
                else:
                    if not items:
                        sys.stdout.write("No snapshots found.\n")
                    else:
                        for it in items:
                            sys.stdout.write(
                                f"{it['id']}  {it['ts']}  files={it['file_count']}  bytes={it['total_bytes']}  label={it['label']}\n"
                            )
                return 0
            removed = prune_snapshots(ns.repo, max_snapshots=ns.max_count, max_age_days=ns.max_age_days)
            sys.stdout.write(f"Pruned {removed} snapshot(s).\n")
            return 0
    except (UndoError, OSError, subprocess.CalledProcessError) as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(cli_main())
