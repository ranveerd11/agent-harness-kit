#!/usr/bin/env python3
"""Verifiable SHA-256 hash-chained local audit log and `harness-kit audit` CLI.

Zero-dependency stdlib implementation:
- Append-only JSONL under ${XDG_STATE_HOME:-~/.local/state}/agent-harness-kit/audit.jsonl
  (0700 directory, 0600 file permissions, symlink refusal, UID ownership check)
- Separate lockfile (<audit_path>.lock) with lazy-imported fcntl.flock / msvcrt fallback
- O(1) bounded tail-seek for previous entry_hash (no full-file scans on hot path)
- Torn-tail recovery (starts a new recovery segment marked with chain_recovery)
- Size-based rotation (10 MiB default; fsync on rotation only to preserve <50ms p95 SLO)
- Scrubber-backed redacted_preview (<=256 chars) so raw secrets are never persisted
- CLI: `--since`, `--verify-chain`, `--format table|json|csv|sarif`, `--decision`, `--rule`, `--limit`
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
from typing import Any, Optional

HARNESS_SCHEMA_VERSION = "1.2.0"
AUDIT_SCHEMA_VERSION = 1
VALID_AUDIT_EVENTS = frozenset(
    {
        "PreToolUse",
        "PostToolUse",
        "ALLOW_ONCE_OVERRIDE",
        "ALLOW_ONCE_DENIED",
        "UNDO",
        "SYNC",
        "SANDBOX_DENY",
    }
)
GENESIS_HASH = "0" * 64
MAX_PREVIEW_CHARS = 256
TAIL_SEEK_BYTES = 16384
DEFAULT_ROTATE_BYTES = 10 * 1024 * 1024  # 10 MiB

_SCRUB_FN: Any = None
_SCRUB_LOADED = False

# Minimal fallback regexes only if sibling post-tool-secret-scrubber.py is absent
_FALLBACK_SECRET_RE = re.compile(
    r"(?:sk-ant-[A-Za-z0-9_-]{20,256}|sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,256}|"
    r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,128}|gh[pousr]_[A-Za-z0-9_]{30,255}|"
    r"AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35})"
)
_DURATION_RE = re.compile(r"^(\d+)\s*([smhdw])$", re.IGNORECASE)


def resolve_state_dir() -> Path:
    home = Path.home().resolve(strict=False)
    xdg_state = os.environ.get("XDG_STATE_HOME", "").strip()
    base = Path(xdg_state).expanduser() if xdg_state else (home / ".local" / "state")
    return base.resolve(strict=False) / "agent-harness-kit"


def resolve_audit_file(explicit_file: Optional[str] = None) -> Path:
    if explicit_file:
        return Path(explicit_file).expanduser().resolve(strict=False)
    env_audit = os.environ.get("HFY_AUDIT_FILE", "").strip()
    if env_audit:
        return Path(env_audit).expanduser().resolve(strict=False)
    return resolve_state_dir() / "audit.jsonl"


def _load_scrub_fn():
    global _SCRUB_FN, _SCRUB_LOADED
    if _SCRUB_LOADED:
        return _SCRUB_FN
    _SCRUB_LOADED = True
    scrubber_path = Path(__file__).resolve().parent / "post-tool-secret-scrubber.py"
    if scrubber_path.is_file():
        try:
            spec = importlib.util.spec_from_file_location("_harness_audit_scrubber", scrubber_path)
            if spec and spec.loader:
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                fn = getattr(mod, "scrub_text", None)
                if callable(fn):
                    _SCRUB_FN = fn
        except Exception:
            _SCRUB_FN = None
    return _SCRUB_FN


def scrub_preview(raw_text: str) -> str:
    if not raw_text:
        return ""
    # Scrub full text (bounded to 16 KiB) BEFORE truncating so secrets spanning the boundary are redacted
    bounded = raw_text[:16384]
    scrub_fn = _load_scrub_fn()
    if scrub_fn is not None:
        try:
            redacted, _ = scrub_fn(bounded)
        except Exception:
            redacted = _FALLBACK_SECRET_RE.sub("[REDACTED:SECRET]", bounded)
    else:
        redacted = _FALLBACK_SECRET_RE.sub("[REDACTED:SECRET]", bounded)
    one_line = " ".join(redacted.replace("\r", " ").replace("\n", " ").split())
    if len(one_line) > MAX_PREVIEW_CHARS:
        return one_line[: MAX_PREVIEW_CHARS - 3] + "..."
    return one_line


def _ensure_secure_dir(dir_path: Path) -> None:
    # Refuse symlinks on the target state directory itself
    if dir_path.is_symlink():
        raise OSError(f"Refusing symlinked audit state directory: {dir_path}")
    dir_path.mkdir(parents=True, exist_ok=True, mode=0o700)
    st = os.lstat(dir_path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise OSError(f"Audit state path is not a regular directory: {dir_path}")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise OSError(f"Audit state directory '{dir_path}' is not owned by current user.")
    try:
        if stat.S_IMODE(st.st_mode) != 0o700:
            os.chmod(dir_path, 0o700)
    except OSError:
        pass


def ensure_secure_state_subdir(
    subdir_name: str,
    *,
    state_root: Optional[Path] = None,
    create: bool = True,
) -> Path:
    """Validate and optionally create a 0700 owner-only state subdirectory (no symlinks)."""
    if not subdir_name or "/" in subdir_name or "\\" in subdir_name or subdir_name in {".", ".."}:
        raise ValueError(f"Invalid state subdirectory name: {subdir_name!r}")
    root = state_root if state_root is not None else resolve_state_dir()
    if root.is_symlink():
        raise OSError(f"Refusing symlinked harness state root: {root}")
    if create:
        _ensure_secure_dir(root)
    elif root.exists():
        st_r = os.lstat(root)
        if stat.S_ISLNK(st_r.st_mode) or not stat.S_ISDIR(st_r.st_mode):
            raise OSError(f"Harness state root is not a regular directory: {root}")
        if hasattr(os, "getuid") and st_r.st_uid != os.getuid():
            raise OSError(f"Harness state root '{root}' is not owned by current user.")
        if (stat.S_IMODE(st_r.st_mode) & 0o077) != 0:
            raise OSError(f"Harness state root '{root}' has unsafe permissions ({oct(stat.S_IMODE(st_r.st_mode))}).")

    sub = root / subdir_name
    if sub.is_symlink():
        raise OSError(f"Refusing symlinked harness state subdirectory: {sub}")
    if create:
        _ensure_secure_dir(sub)
    elif sub.exists():
        st_s = os.lstat(sub)
        if stat.S_ISLNK(st_s.st_mode) or not stat.S_ISDIR(st_s.st_mode):
            raise OSError(f"Harness state subdirectory is not a regular directory: {sub}")
        if hasattr(os, "getuid") and st_s.st_uid != os.getuid():
            raise OSError(f"Harness state subdirectory '{sub}' is not owned by current user.")
        if (stat.S_IMODE(st_s.st_mode) & 0o077) != 0:
            raise OSError(f"Harness state subdirectory '{sub}' has unsafe permissions ({oct(stat.S_IMODE(st_s.st_mode))}).")
    return sub


def _open_secure_append(file_path: Path) -> int:
    flags = os.O_CREAT | os.O_APPEND | os.O_WRONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(file_path), flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"Audit log path '{file_path}' is not a regular file.")
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise OSError(f"Audit log file '{file_path}' is not owned by current user.")
        if stat.S_IMODE(st.st_mode) != 0o600:
            try:
                os.fchmod(fd, 0o600)
            except (AttributeError, OSError):
                pass
    except Exception:
        os.close(fd)
        raise
    return fd


def _acquire_lock(lock_path: Path) -> tuple[int, str]:
    flags = os.O_CREAT | os.O_RDWR
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(lock_path), flags, 0o600)
    try:
        import fcntl  # POSIX

        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd, "fcntl"
    except ImportError:
        try:
            import msvcrt  # Windows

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


def _canonical_json(obj: dict[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_entry_hash(entry_without_hash: dict[str, Any], prev_hash: str) -> str:
    canonical = _canonical_json(entry_without_hash)
    return hashlib.sha256((prev_hash + "\n" + canonical).encode("utf-8")).hexdigest()


def _read_tail_hash_and_state(audit_path: Path) -> tuple[str, bool, bool]:
    """Read tail entry hash in O(1) bounded seek.

    Returns (prev_hash, needs_leading_newline, torn_tail_detected).
    """
    if not audit_path.exists():
        return GENESIS_HASH, False, False
    st = os.lstat(audit_path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise OSError(f"Audit log path '{audit_path}' is not a regular file.")
    size = st.st_size
    if size == 0:
        return GENESIS_HASH, False, False

    read_len = min(size, TAIL_SEEK_BYTES)
    with open(audit_path, "rb") as f:
        f.seek(size - read_len)
        chunk = f.read(read_len)

    needs_nl = not chunk.endswith(b"\n")
    lines = chunk.splitlines()
    # Find last non-empty line
    last_raw: Optional[bytes] = None
    for raw_line in reversed(lines):
        if raw_line.strip():
            last_raw = raw_line
            break
    if last_raw is None:
        return GENESIS_HASH, needs_nl, False

    try:
        parsed = json.loads(last_raw.decode("utf-8"))
        if isinstance(parsed, dict):
            eh = parsed.get("entry_hash")
            if isinstance(eh, str) and len(eh) == 64 and all(c in "0123456789abcdef" for c in eh):
                return eh, needs_nl, False
            if eh == "":
                return GENESIS_HASH, needs_nl, False
    except Exception:
        pass
    return GENESIS_HASH, needs_nl, True


def _increment_degraded_marker(audit_path: Path, error_msg: str) -> None:
    try:
        marker = audit_path.parent / ".degraded"
        if marker.parent.is_dir() and not marker.is_symlink():
            count = 0
            if marker.is_file():
                try:
                    data = json.loads(marker.read_text(encoding="utf-8"))
                    count = int(data.get("count", 0))
                except Exception:
                    count = 0
            payload = {
                "count": count + 1,
                "last_ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "last_error": error_msg[:200],
            }
            fd = os.open(str(marker), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            try:
                os.write(fd, json.dumps(payload).encode("utf-8"))
            finally:
                os.close(fd)
    except Exception:
        pass


def record_audit_event(
    *,
    event: str,
    harness: str,
    repo_root: str,
    session_id: str,
    tier_role: str,
    tool_name: str,
    raw_command: str,
    decision: str,
    rule_id: str,
    latency_ms: float,
    enforcement: str = "enforced",
    exempted_by: Optional[str] = None,
    hash_chain: bool = True,
    required: bool = False,
    audit_file: Optional[str] = None,
    rotate_bytes: int = DEFAULT_ROTATE_BYTES,
) -> tuple[bool, str]:
    """Append a single audit event with exclusive file locking and SHA-256 hash chaining."""
    audit_path = resolve_audit_file(audit_file)
    try:
        if audit_path.exists() and audit_path.is_dir():
            raise OSError(f"Audit log path '{audit_path}' is a directory, not a file.")
        _ensure_secure_dir(audit_path.parent)
        lock_path = audit_path.with_name(audit_path.name + ".lock")
        lock_fd, lock_kind = _acquire_lock(lock_path)
        try:
            rotated = False
            if audit_path.exists() and not audit_path.is_symlink():
                st = os.lstat(audit_path)
                if stat.S_ISREG(st.st_mode) and rotate_bytes > 0 and st.st_size >= rotate_bytes:
                    ts_tag = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                    rotated_path = audit_path.with_name(f"{audit_path.stem}.{ts_tag}{audit_path.suffix}")
                    try:
                        rfd = os.open(str(audit_path), os.O_RDONLY)
                        try:
                            os.fsync(rfd)
                        finally:
                            os.close(rfd)
                    except OSError:
                        pass
                    os.replace(audit_path, rotated_path)
                    rotated = True

            if rotated:
                prev_hash, needs_nl, torn = GENESIS_HASH, False, False
            else:
                prev_hash, needs_nl, torn = _read_tail_hash_and_state(audit_path)

            ts_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            cmd_sha = hashlib.sha256((raw_command or "").encode("utf-8", errors="replace")).hexdigest()
            entry: dict[str, Any] = {
                "schema": AUDIT_SCHEMA_VERSION,
                "ts": ts_str,
                "event": event,
                "harness": harness or "unknown",
                "repo_root": repo_root or "",
                "session_id": session_id or "",
                "tier_role": tier_role or "",
                "tool_name": tool_name or "",
                "command_sha256": cmd_sha,
                "redacted_preview": scrub_preview(raw_command or ""),
                "decision": decision,
                "rule_id": rule_id or "",
                "enforcement": enforcement or "enforced",
                "exempted_by": exempted_by,
                "latency_ms": round(max(0.0, float(latency_ms)), 2),
                "prev_hash": prev_hash if hash_chain else "",
            }
            if torn:
                entry["chain_recovery"] = "torn_tail_detected"
            if rotated:
                entry["chain_segment"] = "rotated"

            if hash_chain:
                entry["entry_hash"] = compute_entry_hash(entry, prev_hash)
            else:
                entry["entry_hash"] = ""

            line_bytes = (("\n" if needs_nl else "") + _canonical_json(entry) + "\n").encode("utf-8")
            fd = _open_secure_append(audit_path)
            try:
                view = memoryview(line_bytes)
                written = 0
                while written < len(line_bytes):
                    written += os.write(fd, view[written:])
            finally:
                os.close(fd)
            return True, ""
        finally:
            _release_lock(lock_fd, lock_kind)
    except Exception as exc:
        err_msg = f"Audit log write failed ({audit_path}): {exc}"
        _increment_degraded_marker(audit_path, err_msg)
        if not required:
            sys.stderr.write(f"Warning: {err_msg}\n")
        return False, err_msg


def verify_audit_chain(audit_path: Path) -> tuple[bool, dict[str, Any]]:
    """Cryptographically verify the SHA-256 hash chain in an audit JSONL file."""
    report: dict[str, Any] = {
        "file": str(audit_path),
        "entries": 0,
        "chained_entries": 0,
        "recovery_segments": 0,
        "errors": [],
        "head_hash": "",
    }
    if not audit_path.is_file():
        report["errors"].append(f"Audit file not found: {audit_path}")
        return False, report

    expected_prev = GENESIS_HASH
    with open(audit_path, "r", encoding="utf-8", errors="replace") as f:
        for lineno, raw_line in enumerate(f, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except Exception as exc:
                report["errors"].append(f"Line {lineno}: malformed JSON ({exc})")
                continue
            if not isinstance(obj, dict):
                report["errors"].append(f"Line {lineno}: entry is not a JSON object")
                continue

            report["entries"] += 1
            entry_hash = obj.get("entry_hash")
            prev_hash = obj.get("prev_hash")
            if entry_hash == "" and prev_hash == "":
                # Unchained entry (hash_chain=False)
                continue

            report["chained_entries"] += 1
            if obj.get("chain_recovery") == "torn_tail_detected":
                report["recovery_segments"] += 1
                expected_prev = GENESIS_HASH

            if prev_hash != expected_prev:
                report["errors"].append(
                    f"Line {lineno}: broken prev_hash link (expected {expected_prev[:12]}..., got {str(prev_hash)[:12]}...)"
                )

            without_hash = {k: v for k, v in obj.items() if k != "entry_hash"}
            recomputed = compute_entry_hash(without_hash, str(prev_hash or ""))
            if entry_hash != recomputed:
                report["errors"].append(
                    f"Line {lineno}: entry_hash mismatch (tampered entry; expected {recomputed[:12]}..., got {str(entry_hash)[:12]}...)"
                )
            expected_prev = str(entry_hash or "")
            report["head_hash"] = expected_prev

    return len(report["errors"]) == 0, report


def _parse_since(since_str: Optional[str]) -> Optional[datetime]:
    if not since_str:
        return None
    s = since_str.strip()
    m = _DURATION_RE.match(s)
    if m:
        qty = int(m.group(1))
        unit = m.group(2).lower()
        mult = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[unit]
        return datetime.now(timezone.utc) - timedelta(seconds=qty * mult)
    # Try ISO date or datetime
    try:
        iso = s.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError as exc:
        raise ValueError(f"Invalid --since value {since_str!r}; use e.g. '7d', '24h', or ISO date.") from exc


def load_entries(
    audit_path: Path,
    *,
    since: Optional[datetime] = None,
    decision: Optional[str] = None,
    rule_prefix: Optional[str] = None,
    limit: Optional[int] = None,
) -> list[dict[str, Any]]:
    if not audit_path.is_file():
        return []
    entries: list[dict[str, Any]] = []
    with open(audit_path, "r", encoding="utf-8", errors="replace") as f:
        for raw_line in f:
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except Exception:
                continue
            if not isinstance(obj, dict):
                continue
            if since is not None:
                ts_raw = obj.get("ts")
                if isinstance(ts_raw, str):
                    try:
                        dt = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
                        if dt.tzinfo is None:
                            dt = dt.replace(tzinfo=timezone.utc)
                        if dt < since:
                            continue
                    except ValueError:
                        continue
            if decision and obj.get("decision") != decision:
                continue
            if rule_prefix and not str(obj.get("rule_id") or "").startswith(rule_prefix):
                continue
            entries.append(obj)
    if limit is not None and limit > 0:
        entries = entries[-limit:]
    return entries


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int((pct / 100.0) * (len(ordered) - 1) + 0.999999)))
    return round(ordered[idx], 2)


def summarize_entries(entries: list[dict[str, Any]], audit_path: Path) -> dict[str, Any]:
    decisions: dict[str, int] = {}
    enforcements: dict[str, int] = {}
    rules: dict[str, int] = {}
    harnesses: dict[str, int] = {}
    latencies: list[float] = []

    for e in entries:
        dec = str(e.get("decision") or "unknown")
        decisions[dec] = decisions.get(dec, 0) + 1
        enf = str(e.get("enforcement") or "enforced")
        enforcements[enf] = enforcements.get(enf, 0) + 1
        har = str(e.get("harness") or "unknown")
        harnesses[har] = harnesses.get(har, 0) + 1
        rid = str(e.get("rule_id") or "")
        if rid:
            rules[rid] = rules.get(rid, 0) + 1
        lat = e.get("latency_ms")
        if isinstance(lat, (int, float)):
            latencies.append(float(lat))

    top_rules = sorted(rules.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
    degraded_info: Optional[dict[str, Any]] = None
    marker = audit_path.parent / ".degraded"
    if marker.is_file():
        try:
            degraded_info = json.loads(marker.read_text(encoding="utf-8"))
        except Exception:
            degraded_info = {"count": 1, "last_error": "unreadable marker"}

    return {
        "file": str(audit_path),
        "total": len(entries),
        "decisions": decisions,
        "enforcements": enforcements,
        "harnesses": harnesses,
        "top_rules": [{"rule_id": r, "count": c} for r, c in top_rules],
        "latency_ms": {
            "p50": _percentile(latencies, 50.0),
            "p95": _percentile(latencies, 95.0),
            "max": round(max(latencies), 2) if latencies else 0.0,
        },
        "degraded": degraded_info,
    }


def _format_table(summary: dict[str, Any], entries: list[dict[str, Any]]) -> str:
    lines: list[str] = [
        f"Audit Log Summary ({summary['file']})",
        f"  Total events : {summary['total']}",
        f"  Decisions    : {json.dumps(summary['decisions'], sort_keys=True)}",
        f"  Enforcement  : {json.dumps(summary['enforcements'], sort_keys=True)}",
        f"  Harnesses    : {json.dumps(summary['harnesses'], sort_keys=True)}",
        f"  Latency (ms) : p50={summary['latency_ms']['p50']}  p95={summary['latency_ms']['p95']}  max={summary['latency_ms']['max']}",
    ]
    if summary.get("degraded"):
        deg = summary["degraded"]
        lines.append(
            f"  WARNING      : Audit logging degraded {deg.get('count', '?')} time(s) (last: {deg.get('last_error', '')})"
        )
    if summary["top_rules"]:
        lines.append("  Top rules triggered:")
        for item in summary["top_rules"]:
            lines.append(f"    - {item['rule_id']}: {item['count']}")
    recent_blocks = [e for e in entries if e.get("decision") in {"deny", "ask", "scrub"}][-5:]
    if recent_blocks:
        lines.append("  Recent blocks/scrubs:")
        for e in recent_blocks:
            lines.append(
                f"    [{e.get('ts', '')}] {e.get('decision')} {e.get('rule_id') or '-'} ({e.get('harness')}/{e.get('tool_name')}): {e.get('redacted_preview', '')[:80]}"
            )
    return "\n".join(lines) + "\n"


def _format_csv(entries: list[dict[str, Any]]) -> str:
    import csv
    import io

    cols = [
        "ts",
        "event",
        "harness",
        "repo_root",
        "session_id",
        "tier_role",
        "tool_name",
        "decision",
        "rule_id",
        "enforcement",
        "exempted_by",
        "latency_ms",
        "command_sha256",
        "redacted_preview",
        "entry_hash",
    ]
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    writer.writeheader()
    for e in entries:
        writer.writerow({k: ("" if e.get(k) is None else e.get(k)) for k in cols})
    return buf.getvalue()


def _format_sarif(entries: list[dict[str, Any]]) -> str:
    results: list[dict[str, Any]] = []
    rules_seen: dict[str, dict[str, Any]] = {}
    for e in entries:
        dec = e.get("decision")
        if dec not in {"deny", "ask", "scrub"}:
            continue
        rid = str(e.get("rule_id") or f"harness.{dec}")
        if rid not in rules_seen:
            rules_seen[rid] = {"id": rid, "shortDescription": {"text": f"Harness security rule {rid}"}}
        level = "error" if dec == "deny" else "warning"
        results.append(
            {
                "ruleId": rid,
                "level": level,
                "message": {
                    "text": (
                        f"{e.get('event')} {dec} on {e.get('harness')}/{e.get('tool_name')}: "
                        f"{e.get('redacted_preview', '')}"
                    )
                },
                "properties": {
                    "ts": e.get("ts"),
                    "session_id": e.get("session_id"),
                    "enforcement": e.get("enforcement"),
                    "command_sha256": e.get("command_sha256"),
                    "entry_hash": e.get("entry_hash"),
                },
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agent-harness-kit",
                        "version": HARNESS_SCHEMA_VERSION,
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def cli_main(argv: Optional[list[str]] = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="harness-kit audit",
        description="Inspect and verify tamper-evident SHA-256 hash-chained local audit receipts.",
    )
    parser.add_argument("--file", default=None, help="Path to audit.jsonl (defaults to XDG state path).")
    parser.add_argument("--since", default=None, help="Filter window (e.g. 7d, 24h, 2w, or ISO date).")
    parser.add_argument("--verify-chain", action="store_true", help="Verify cryptographic SHA-256 hash chain integrity.")
    parser.add_argument("--format", choices=("table", "json", "csv", "sarif"), default="table", help="Output format.")
    parser.add_argument("--decision", default=None, help="Filter by decision (allow, deny, ask, scrub).")
    parser.add_argument("--rule", default=None, help="Filter by rule_id prefix.")
    parser.add_argument("--limit", type=int, default=None, help="Limit to most recent N matching entries.")
    ns = parser.parse_args(argv)

    audit_path = resolve_audit_file(ns.file)

    if ns.verify_chain:
        ok, report = verify_audit_chain(audit_path)
        if ns.format == "json":
            sys.stdout.write(json.dumps({"ok": ok, **report}, indent=2) + "\n")
        else:
            if ok:
                sys.stdout.write(
                    f"OK: Audit chain verified ({report['entries']} entries, {report['chained_entries']} chained, head={report['head_hash'][:16]}...).\n"
                )
            else:
                sys.stdout.write(
                    f"FAILED: Audit chain integrity check failed ({len(report['errors'])} error(s)):\n"
                )
                for err in report["errors"][:20]:
                    sys.stdout.write(f"  - {err}\n")
        return 0 if ok else 1

    try:
        since_dt = _parse_since(ns.since)
    except ValueError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 2

    entries = load_entries(
        audit_path,
        since=since_dt,
        decision=ns.decision,
        rule_prefix=ns.rule,
        limit=ns.limit,
    )
    summary = summarize_entries(entries, audit_path)

    if ns.format == "json":
        sys.stdout.write(json.dumps({"summary": summary, "entries": entries}, indent=2) + "\n")
    elif ns.format == "csv":
        sys.stdout.write(_format_csv(entries))
    elif ns.format == "sarif":
        sys.stdout.write(_format_sarif(entries))
    else:
        sys.stdout.write(_format_table(summary, entries))
    return 0


if __name__ == "__main__":
    raise SystemExit(cli_main())
