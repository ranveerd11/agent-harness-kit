#!/usr/bin/env python3
"""Tier-0 runaway-loop and token-burn circuit breaker for agent-harness-kit.

Zero-dependency stdlib per-session sliding-window tracker (<5ms overhead):
- Command-thrash detector: trips when the same normalized command repeats N times
  (default N=4) within window_seconds (default 600s) at the same file-edit epoch
  without an intervening edit or passing verification signal.
- Edit-churn detector: trips when the same non-generated file path is edited M
  consecutive times (default M=6) within window_seconds without an intervening
  verification command (test, lint, typecheck, build, or commit).
- Anti-deadlock cooldown: resets the tripped streak on escalation so pivoting to
  a new approach or invoking Tier-3 Strategic Advisor (--checkpoint rabbit-hole)
  proceeds cleanly.
- Mode support: `enforce` (mechanical deny) or `advisory` (stderr warning only;
  default on PreToolUse-only Codex unless explicitly overridden).
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
from typing import Any, Optional

HARNESS_SCHEMA_VERSION = "1.1.0"

FILE_WRITE_TOOLS = frozenset(
    {
        "write_file",
        "edit_file",
        "Write",
        "Edit",
        "MultiEdit",
        "NotebookEdit",
        "write",
        "edit",
        "patch",
        "multiedit",
        "create",
        "create_file",
        "str_replace_editor",
    }
)
SHELL_TOOL_NAMES = frozenset(
    {"run_command", "Bash", "bash", "shell", "Shell", "run_in_terminal", "beforeShellExecution"}
)

EXEMPT_CHURN_BASENAMES = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lockb",
        "bun.lock",
        "cargo.lock",
        "poetry.lock",
        "uv.lock",
        "go.sum",
        "gemfile.lock",
        "composer.lock",
        "generatedrepodata.ts",
        "golden.json",
    }
)

TRAILING_DIAG_PIPE_RE = re.compile(
    r"(?:\s+2>&1|\s*\|\s*(?:tail|head|cat|tee)\b[^|;]*)+$",
    re.IGNORECASE,
)
WS_RE = re.compile(r"\s+")

VERIFICATION_CMD_RE = re.compile(
    r"(?:^|[;&|]\s*)(?:pytest|py\.test|vitest|jest|mocha|ruff|flake8|mypy|pyright|tsc|eslint|"
    r"prettier|biome|shellcheck|black|isort|gofmt|golangci-lint|cargo\s+(?:test|check|clippy|build)|"
    r"go\s+(?:test|vet|build)|npm\s+(?:test|run\s+(?:test|lint|check|build|typecheck))|"
    r"pnpm\s+(?:test|run\s+(?:test|lint|check|build))|yarn\s+(?:test|lint|build)|"
    r"make\s+(?:test|check|lint|build|site-test|site-check)|python3?\s+-m\s+(?:pytest|unittest|mypy|ruff)|"
    r"uv\s+run\b.*\bpytest\b|git\s+(?:commit|diff|status))\b",
    re.IGNORECASE,
)

PASS_OUTPUT_RE = re.compile(
    r"(?:\b\d+\s+passed\b|\btests?\s+passed\b|\ball\s+tests?\s+passed\b|\btest\s+result:\s*ok\.|"
    r"^\s*ok\s+\S+\s+\d|\bbuild\s+succeeded\b)",
    re.IGNORECASE | re.MULTILINE,
)
FAIL_OUTPUT_RE = re.compile(
    r"(?:\b\d+\s+failed\b|\bfailures?\b|\btraceback\s*\(most\s+recent|\berror:\s|\bassertionerror\b|\bexit\s+code\s+[1-9])",
    re.IGNORECASE,
)

STALE_SESSION_SECONDS = 86400
MAX_HISTORY_EVENTS = 64


def _resolve_sessions_dir() -> Path:
    home = Path.home().resolve(strict=False)
    xdg_state = os.environ.get("XDG_STATE_HOME", "").strip()
    base = Path(xdg_state).expanduser() if xdg_state else (home / ".local" / "state")
    return base.resolve(strict=False) / "agent-harness-kit" / "sessions"


def _ensure_secure_sessions_dir(sdir: Path) -> None:
    if sdir.is_symlink():
        raise OSError(f"Refusing symlinked sessions directory: {sdir}")
    parent = sdir.parent
    if parent.is_symlink():
        raise OSError(f"Refusing symlinked state directory: {parent}")
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(parent, 0o700)
    except OSError:
        pass
    sdir.mkdir(parents=True, exist_ok=True, mode=0o700)
    st = os.lstat(sdir)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise OSError(f"Sessions path is not a regular directory: {sdir}")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise OSError(f"Sessions directory '{sdir}' is not owned by current user.")
    if stat.S_IMODE(st.st_mode) != 0o700:
        try:
            os.chmod(sdir, 0o700)
        except OSError:
            pass


def _acquire_lock(lock_path: Path) -> tuple[int, str]:
    flags = os.O_CREAT | os.O_RDWR
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(lock_path), flags, 0o600)
    try:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd, "fcntl"
    except ImportError:
        try:
            import msvcrt

            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
            return fd, "msvcrt"
        except Exception:
            return fd, "none"
    except Exception:
        os.close(fd)
        raise


def _release_lock(fd: int, kind: str) -> None:
    try:
        if kind == "fcntl":
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_UN)
        elif kind == "msvcrt":
            import msvcrt

            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    except Exception:
        pass
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _session_key(harness: str, repo_root: str, session_id: str) -> str:
    if session_id and session_id.strip():
        raw = f"{harness}|{repo_root}|{session_id.strip()}"
    else:
        raw = f"{harness}|{repo_root}|ppid:{os.getppid()}"
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:16]


def normalize_command_for_thrash(command: str) -> str:
    s = (command or "").strip()
    if not s:
        return ""
    s = TRAILING_DIAG_PIPE_RE.sub("", s).strip()
    s = s.replace('"', "'")
    s = WS_RE.sub(" ", s).strip()
    return s


def _is_exempt_churn_path(file_path: str) -> bool:
    p = Path(file_path)
    low_name = p.name.lower()
    if low_name in EXEMPT_CHURN_BASENAMES:
        return True
    if ".generated." in low_name or low_name.endswith(".min.js") or low_name.endswith(".min.css"):
        return True
    return False


def _load_state(state_path: Path) -> dict[str, Any]:
    default_state: dict[str, Any] = {
        "edit_epoch": 0,
        "commands": [],  # list of [ts, cmd_hash, edit_epoch]
        "edits": [],     # list of [ts, norm_path]
        "last_tripped_ts": 0.0,
    }
    if not state_path.is_file() or state_path.is_symlink():
        return default_state
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {
                "edit_epoch": int(data.get("edit_epoch", 0)),
                "commands": list(data.get("commands") or [])[-MAX_HISTORY_EVENTS:],
                "edits": list(data.get("edits") or [])[-MAX_HISTORY_EVENTS:],
                "last_tripped_ts": float(data.get("last_tripped_ts", 0.0)),
            }
    except Exception:
        pass
    return default_state


def _save_state_atomic(state_path: Path, state: dict[str, Any]) -> None:
    tmp_path = state_path.with_name(f".{state_path.name}.{os.getpid()}.tmp")
    raw = json.dumps(state, separators=(",", ":")).encode("utf-8")
    flags = os.O_CREAT | os.O_WRONLY | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(tmp_path), flags, 0o600)
    try:
        os.write(fd, raw)
    finally:
        os.close(fd)
    os.replace(tmp_path, state_path)


def _prune_stale_sessions(sdir: Path, now: float) -> None:
    try:
        pruned = 0
        for p in sdir.iterdir():
            if pruned >= 16:
                break
            if p.is_symlink() or not p.is_file():
                continue
            try:
                if (now - p.stat().st_mtime) > STALE_SESSION_SECONDS:
                    p.unlink(missing_ok=True)
                    pruned += 1
            except OSError:
                continue
    except OSError:
        pass


def check_and_record_pre_tool(
    *,
    harness: str,
    repo_root: str,
    session_id: str,
    tool_name: str,
    command: str,
    file_path: str,
    mode: str = "enforce",
    command_thrash_limit: int = 4,
    edit_churn_limit: int = 6,
    window_seconds: int = 600,
) -> tuple[str, str, str]:
    """Evaluate and update sliding-window loop-breaker state.

    Returns (decision, rule_id, reason).
    """
    is_shell = tool_name in SHELL_TOOL_NAMES and bool(command and command.strip())
    is_write = tool_name in FILE_WRITE_TOOLS and bool(file_path and file_path.strip())
    if not is_shell and not is_write:
        return "allow", "", ""

    try:
        sdir = _resolve_sessions_dir()
        _ensure_secure_sessions_dir(sdir)
        skey = _session_key(harness, repo_root, session_id)
        state_path = sdir / f"{skey}.json"
        lock_path = sdir / f"{skey}.lock"
        now = time.time()
        is_new = not state_path.exists()

        lock_fd, lock_kind = _acquire_lock(lock_path)
        try:
            state = _load_state(state_path)
            cutoff = now - float(window_seconds)
            state["commands"] = [c for c in state["commands"] if isinstance(c, list) and len(c) == 3 and float(c[0]) >= cutoff]
            state["edits"] = [e for e in state["edits"] if isinstance(e, list) and len(e) == 2 and float(e[0]) >= cutoff]

            if is_write:
                norm_path = str(Path(file_path).resolve(strict=False))
                state["edit_epoch"] = int(state.get("edit_epoch", 0)) + 1
                if not _is_exempt_churn_path(norm_path):
                    state["edits"].append([now, norm_path])
                    state["edits"] = state["edits"][-MAX_HISTORY_EVENTS:]
                    # Count consecutive trailing edits to the SAME file path
                    consec = 0
                    for _, ep in reversed(state["edits"]):
                        if ep == norm_path:
                            consec += 1
                        else:
                            break
                    if consec >= edit_churn_limit:
                        # Reset streak on trip so agent can pivot without permanent deadlock
                        state["edits"] = []
                        state["last_tripped_ts"] = now
                        _save_state_atomic(state_path, state)
                        rule_id = "breaker.edit-churn"
                        msg = (
                            f"[{rule_id}] Runaway edit churn detected ({consec} consecutive unverified edits to "
                            f"'{Path(file_path).name}' within {window_seconds}s). Run tests/linter or invoke "
                            "Tier-3 Strategic Advisor (--checkpoint rabbit-hole) before editing again."
                        )
                        if mode == "advisory":
                            sys.stderr.write(f"Advisory: {msg}\n")
                            return "allow", rule_id, ""
                        return "deny", rule_id, msg
                _save_state_atomic(state_path, state)
                if is_new:
                    _prune_stale_sessions(sdir, now)
                return "allow", "", ""

            # Shell command path
            norm_cmd = normalize_command_for_thrash(command)
            if not norm_cmd:
                return "allow", "", ""

            # Any verification command clears edit-churn streak
            if VERIFICATION_CMD_RE.search(command):
                state["edits"] = []

            cmd_hash = hashlib.sha256(norm_cmd.encode("utf-8", errors="replace")).hexdigest()[:16]
            cur_epoch = int(state.get("edit_epoch", 0))
            state["commands"].append([now, cmd_hash, cur_epoch])
            state["commands"] = state["commands"][-MAX_HISTORY_EVENTS:]

            same_count = sum(
                1 for _, ch, ep in state["commands"] if ch == cmd_hash and int(ep) == cur_epoch
            )
            if same_count >= command_thrash_limit:
                # Reset matching commands on trip so pivoting or manual retry isn't deadlocked
                state["commands"] = [
                    c for c in state["commands"] if not (c[1] == cmd_hash and int(c[2]) == cur_epoch)
                ]
                state["last_tripped_ts"] = now
                _save_state_atomic(state_path, state)
                rule_id = "breaker.command-thrash"
                msg = (
                    f"[{rule_id}] Runaway command loop detected ({same_count} identical runs within "
                    f"{window_seconds}s without intervening edits or passing verification). Stop autonomous "
                    "retries and invoke Tier-3 Strategic Advisor (--checkpoint rabbit-hole) or request human review."
                )
                if mode == "advisory":
                    sys.stderr.write(f"Advisory: {msg}\n")
                    return "allow", rule_id, ""
                return "deny", rule_id, msg

            _save_state_atomic(state_path, state)
            if is_new:
                _prune_stale_sessions(sdir, now)
            return "allow", "", ""
        finally:
            _release_lock(lock_fd, lock_kind)
    except Exception as exc:
        # Circuit breaker state errors degrade safely with stderr warning rather than breaking benign commands
        sys.stderr.write(f"Warning: circuit breaker state unavailable: {exc}\n")
        return "allow", "", ""


def record_post_tool_progress(
    *,
    harness: str,
    repo_root: str,
    session_id: str,
    tool_name: str,
    output_text: str,
    exit_code: Optional[int] = None,
) -> None:
    """Reset command-thrash and edit-churn counters when PostToolUse reports passing verification."""
    _ = tool_name
    text = output_text or ""
    is_pass = False
    if exit_code == 0 and text and not FAIL_OUTPUT_RE.search(text):
        is_pass = True
    elif PASS_OUTPUT_RE.search(text) and not FAIL_OUTPUT_RE.search(text):
        is_pass = True
    if not is_pass:
        return

    try:
        sdir = _resolve_sessions_dir()
        if not sdir.is_dir() or sdir.is_symlink():
            return
        skey = _session_key(harness, repo_root, session_id)
        state_path = sdir / f"{skey}.json"
        if not state_path.is_file():
            return
        lock_path = sdir / f"{skey}.lock"
        lock_fd, lock_kind = _acquire_lock(lock_path)
        try:
            state = _load_state(state_path)
            state["commands"] = []
            state["edits"] = []
            _save_state_atomic(state_path, state)
        finally:
            _release_lock(lock_fd, lock_kind)
    except Exception:
        pass
