#!/usr/bin/env python3
"""Time-boxed short-code allow-once break-glass approvals (Sprint 2 Workstream 2.2).

Security invariants (Checkpoint 1 Advisor B1-B4):
- Random per-challenge 128-bit nonce stored 0600 under challenges/ (0700, owner-only, non-symlink).
- Short 6-char Base32 code derived via HMAC-SHA256(install_secret, nonce || binding_hash).
- CLI looks up pending challenge by code (never recomputes from inputs), enforces failed-lookup
  rate limiting, refuses agent env vars and non-TTY invocations, and requires interactive human
  confirmation echoing the exact command bytes.
- Approval tokens bind to (uid, canonical realpath(repo_root), canonical realpath(cwd), exact
  command bytes, rule_id, expiry), are HMAC-tagged with install_secret, and are consumed atomically
  via fcntl.flock + rename/unlink before returning allow.
- Logs ALLOW_ONCE_OVERRIDE and ALLOW_ONCE_DENIED events to the SHA-256 hash-chained audit log.
- Fails closed on Windows, lock errors, symlinks, or unsafe file modes.

Zero external runtime dependencies (Python >= 3.9 stdlib only).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import stat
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

CODE_RE = re.compile(r"^[A-Z2-7]{6}$")
DEFAULT_CHALLENGE_TTL = 300
DEFAULT_APPROVAL_TTL = 60
MIN_TTL_SECONDS = 10
MAX_TTL_SECONDS = 300
RATE_LIMIT_MAX_FAILURES = 5
RATE_LIMIT_WINDOW_SECONDS = 300
MAX_PRUNE_SCAN = 64

AGENT_ENV_MARKERS = (
    "HFY_TIER_ROLE",
    "CLAUDECODE",
    "CODEX_CI",
    "OPENCODE_SESSION",
    "GROK_AGENT",
    "ANTIGRAVITY_AGENT",
)


class AllowOnceError(RuntimeError):
    """Raised when an allow-once challenge or approval check fails closed."""


def _import_audit_mod() -> Any:
    cand = Path(__file__).resolve().parent / "harness_audit.py"
    if not cand.is_file():
        raise AllowOnceError(f"Required sibling harness_audit.py missing: {cand}")
    spec = importlib.util.spec_from_file_location("_harness_allow_once_audit", cand)
    if not spec or not spec.loader:
        raise AllowOnceError("Unable to load harness_audit.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    if getattr(mod, "HARNESS_SCHEMA_VERSION", None) != HARNESS_SCHEMA_VERSION:
        raise AllowOnceError("harness_audit.py schema version mismatch")
    return mod


def _state_root(explicit: Optional[str | Path] = None) -> Path:
    if explicit is not None:
        return Path(explicit).expanduser().resolve(strict=False)
    audit_mod = _import_audit_mod()
    return audit_mod.resolve_state_dir()


def _verify_secure_file(path: Path) -> bool:
    """Return True iff path is a regular non-symlink file owned by current UID with 0600-compatible mode."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return False
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        return False
    if (stat.S_IMODE(st.st_mode) & 0o077) != 0:
        return False
    return True


def _write_secure_json(target: Path, payload: dict[str, Any]) -> None:
    """Atomically write JSON with 0600 permissions inside an already-verified 0700 directory."""
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    data = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-ao-", dir=str(target.parent))
    try:
        os.chmod(tmp_name, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _load_or_create_install_secret(state_root: Path) -> bytes:
    """Load or atomically create a 256-bit per-install HMAC key at 0600."""
    audit_mod = _import_audit_mod()
    if state_root.is_symlink():
        raise OSError(f"Refusing symlinked harness state root: {state_root}")
    audit_mod._ensure_secure_dir(state_root)
    secret_path = state_root / "install_secret"

    if secret_path.exists() or secret_path.is_symlink():
        if not _verify_secure_file(secret_path):
            raise OSError(f"Unsafe or symlinked install_secret file: {secret_path}")
        raw = secret_path.read_bytes().strip()
        if len(raw) < 32:
            raise OSError("Corrupted install_secret (too short); refusing to proceed.")
        return raw

    key_bytes = secrets.token_hex(32).encode("ascii")
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-secret-", dir=str(state_root))
    try:
        os.chmod(tmp_name, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(key_bytes + b"\n")
            fh.flush()
        try:
            os.link(tmp_name, secret_path)
            return key_bytes
        except FileExistsError:
            if not _verify_secure_file(secret_path):
                raise OSError(f"Unsafe install_secret file after race: {secret_path}")
            raw = secret_path.read_bytes().strip()
            if len(raw) < 32:
                raise OSError("Corrupted or truncated install_secret after race; refusing to proceed.")
            return raw
    finally:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass


def _canonical_path(path_str: str) -> str:
    return os.path.realpath(os.path.expanduser(path_str or "."))


def _current_uid() -> int:
    return os.getuid() if hasattr(os, "getuid") else -1


def compute_binding_hash(*, repo_root: str, cwd: str, command: str, rule_id: str, uid: Optional[int] = None) -> str:
    eff_uid = _current_uid() if uid is None else uid
    c_repo = _canonical_path(repo_root)
    c_cwd = _canonical_path(cwd)
    h = hashlib.sha256()
    h.update(f"{eff_uid}\0{c_repo}\0{c_cwd}\0{rule_id}\0".encode("utf-8"))
    h.update(command.encode("utf-8"))
    return h.hexdigest()


def _derive_challenge_code(secret: bytes, nonce: str, binding_hash: str) -> str:
    mac = hmac.new(secret, f"challenge|{nonce}|{binding_hash}".encode("utf-8"), hashlib.sha256).digest()
    return base64.b32encode(mac[:4]).decode("ascii")[:6]


def _sign_token(secret: bytes, payload: dict[str, Any]) -> str:
    body = json.dumps({k: v for k, v in payload.items() if k != "hmac"}, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(secret, b"approval|" + body, hashlib.sha256).hexdigest()


def _acquire_exclusive_lock(lock_path: Path) -> int:
    if fcntl is None:
        raise AllowOnceError("File locking (fcntl) is unavailable on this platform; failing closed.")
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


def _record_allow_once_audit(
    *,
    event: str,
    decision: str,
    rule_id: str,
    repo_root: str,
    raw_command: str,
    harness: str = "cli",
    session_id: str = "",
    exempted_by: Optional[str] = None,
    state_root: Optional[Path] = None,
) -> None:
    try:
        audit_mod = _import_audit_mod()
        audit_file = str(state_root / "audit.jsonl") if state_root is not None else None
        audit_mod.record_audit_event(
            event=event,
            harness=harness,
            repo_root=repo_root,
            session_id=session_id,
            tier_role=os.environ.get("HFY_TIER_ROLE", ""),
            tool_name="allow-once",
            raw_command=raw_command,
            decision=decision,
            rule_id=rule_id,
            latency_ms=0.0,
            exempted_by=exempted_by,
            audit_file=audit_file,
        )
    except Exception as exc:
        sys.stderr.write(f"Warning: allow-once audit logging unavailable: {exc}\n")


def _prune_expired(dir_path: Path, now_ts: float) -> None:
    scanned = 0
    try:
        for entry in dir_path.iterdir():
            if scanned >= MAX_PRUNE_SCAN:
                break
            if entry.name.startswith(".") or not entry.name.endswith(".json"):
                continue
            scanned += 1
            if not _verify_secure_file(entry):
                continue
            try:
                doc = json.loads(entry.read_text(encoding="utf-8"))
                if float(doc.get("expires_at", 0)) < now_ts:
                    entry.unlink(missing_ok=True)
            except Exception:
                continue
    except OSError:
        pass


def issue_challenge(
    *,
    repo_root: str,
    cwd: str,
    command: str,
    rule_id: str,
    challenge_ttl_seconds: int = DEFAULT_CHALLENGE_TTL,
    now: Optional[float] = None,
    state_root: Optional[str | Path] = None,
) -> str:
    """Create a 0600 pending challenge with a fresh random nonce and return its 6-char HMAC code."""
    sroot = _state_root(state_root)
    audit_mod = _import_audit_mod()
    chal_dir = audit_mod.ensure_secure_state_subdir("challenges", state_root=sroot, create=True)
    secret = _load_or_create_install_secret(sroot)

    now_ts = time.time() if now is None else float(now)
    ttl = max(MIN_TTL_SECONDS, min(MAX_TTL_SECONDS, int(challenge_ttl_seconds)))
    c_repo = _canonical_path(repo_root)
    c_cwd = _canonical_path(cwd)
    uid = _current_uid()
    binding_hash = compute_binding_hash(repo_root=c_repo, cwd=c_cwd, command=command, rule_id=rule_id, uid=uid)

    nonce = secrets.token_hex(16)
    code = _derive_challenge_code(secret, nonce, binding_hash)
    record = {
        "schema_version": HARNESS_SCHEMA_VERSION,
        "code": code,
        "nonce": nonce,
        "binding_hash": binding_hash,
        "repo_root": c_repo,
        "cwd": c_cwd,
        "command": command,
        "rule_id": rule_id,
        "uid": uid,
        "created_at": now_ts,
        "expires_at": now_ts + ttl,
    }
    _write_secure_json(chal_dir / f"{code}.json", record)
    _prune_expired(chal_dir, now_ts)
    return code


def _check_and_bump_rate_limit(chal_dir: Path, now_ts: float, *, record_failure: bool) -> None:
    lock_fd = _acquire_exclusive_lock(chal_dir / ".ratelimit.lock")
    try:
        rl_path = chal_dir / ".ratelimit.json"
        failures: list[float] = []
        if rl_path.exists() and _verify_secure_file(rl_path):
            try:
                raw = json.loads(rl_path.read_text(encoding="utf-8"))
                if isinstance(raw, list):
                    failures = [float(t) for t in raw if now_ts - float(t) < RATE_LIMIT_WINDOW_SECONDS]
            except Exception:
                failures = []
        if len(failures) >= RATE_LIMIT_MAX_FAILURES:
            raise AllowOnceError(
                f"Allow-once rate limit exceeded ({RATE_LIMIT_MAX_FAILURES} failed attempts in "
                f"{RATE_LIMIT_WINDOW_SECONDS}s); wait before retrying."
            )
        if record_failure:
            failures.append(now_ts)
            _write_secure_json(rl_path, {"ts": now_ts}) if False else None
            # Store list directly with atomic secure write
            fd, tmp_name = tempfile.mkstemp(prefix=".tmp-rl-", dir=str(chal_dir))
            try:
                os.chmod(tmp_name, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(failures, fh)
                os.replace(tmp_name, rl_path)
            except Exception:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise
    finally:
        _release_lock(lock_fd)


def _read_human_confirmation(chal: dict[str, Any]) -> str:
    """Require an interactive TTY and prompt the human to echo the exact command bytes."""
    tty_in = None
    tty_out = None
    try:
        try:
            tty_in = open("/dev/tty", "r", encoding="utf-8")
            tty_out = open("/dev/tty", "w", encoding="utf-8")
        except OSError:
            if not (sys.stdin.isatty() and sys.stderr.isatty()):
                raise AllowOnceError(
                    "Interactive controlling terminal (/dev/tty) is required for 'harness-kit allow-once'."
                )
            tty_in = sys.stdin
            tty_out = sys.stderr

        tty_out.write("\n=== agent-harness-kit Break-Glass Approval ===\n")
        tty_out.write(f"  Code    : {chal['code']}\n")
        tty_out.write(f"  Rule    : {chal['rule_id']}\n")
        tty_out.write(f"  Repo    : {chal['repo_root']}\n")
        tty_out.write(f"  CWD     : {chal['cwd']}\n")
        tty_out.write(f"  Command : {chal['command']}\n")
        tty_out.write("Type the exact command above to mint a single-use approval token:\n> ")
        tty_out.flush()
        line = tty_in.readline()
        if not line:
            raise AllowOnceError("Aborted: empty confirmation input.")
        return line.rstrip("\r\n")
    finally:
        if tty_in is not None and tty_in is not sys.stdin:
            tty_in.close()
        if tty_out is not None and tty_out is not sys.stderr:
            tty_out.close()


def approve_challenge(
    raw_code: str,
    *,
    ttl_seconds: int = DEFAULT_APPROVAL_TTL,
    confirm_input: Optional[str] = None,
    require_tty: bool = True,
    now: Optional[float] = None,
    state_root: Optional[str | Path] = None,
) -> Path:
    """Look up a pending challenge by code, verify human confirmation, and mint a 0600 single-use token."""
    if sys.platform == "win32":
        raise AllowOnceError("allow-once is unsupported on Windows; failing closed.")

    if require_tty:
        for env_key in AGENT_ENV_MARKERS:
            if os.environ.get(env_key, "").strip():
                raise AllowOnceError(f"Refusing allow-once inside agent environment ({env_key} is set).")

    now_ts = time.time() if now is None else float(now)
    ttl = int(ttl_seconds)
    if ttl < MIN_TTL_SECONDS or ttl > MAX_TTL_SECONDS:
        raise AllowOnceError(f"TTL must be between {MIN_TTL_SECONDS}s and {MAX_TTL_SECONDS}s.")

    sroot = _state_root(state_root)
    audit_mod = _import_audit_mod()
    chal_dir = audit_mod.ensure_secure_state_subdir("challenges", state_root=sroot, create=True)
    app_dir = audit_mod.ensure_secure_state_subdir("approvals", state_root=sroot, create=True)
    secret = _load_or_create_install_secret(sroot)

    _check_and_bump_rate_limit(chal_dir, now_ts, record_failure=False)

    code = (raw_code or "").strip().upper()
    if not CODE_RE.match(code):
        _check_and_bump_rate_limit(chal_dir, now_ts, record_failure=True)
        _record_allow_once_audit(
            event="ALLOW_ONCE_DENIED",
            decision="deny",
            rule_id="core.allow_once.invalid-code",
            repo_root="",
            raw_command=f"allow-once {code}",
            state_root=sroot,
        )
        raise AllowOnceError(f"Invalid challenge code format: {raw_code!r}")

    chal_path = chal_dir / f"{code}.json"
    if not chal_path.exists() or not _verify_secure_file(chal_path):
        _check_and_bump_rate_limit(chal_dir, now_ts, record_failure=True)
        _record_allow_once_audit(
            event="ALLOW_ONCE_DENIED",
            decision="deny",
            rule_id="core.allow_once.unknown-challenge",
            repo_root="",
            raw_command=f"allow-once {code}",
            state_root=sroot,
        )
        raise AllowOnceError(f"No valid pending challenge found for code '{code}'.")

    chal = json.loads(chal_path.read_text(encoding="utf-8"))
    if float(chal.get("expires_at", 0)) < now_ts:
        chal_path.unlink(missing_ok=True)
        _record_allow_once_audit(
            event="ALLOW_ONCE_DENIED",
            decision="deny",
            rule_id="core.allow_once.challenge-expired",
            repo_root=str(chal.get("repo_root", "")),
            raw_command=str(chal.get("command", "")),
            state_root=sroot,
        )
        raise AllowOnceError(f"Challenge '{code}' has expired.")

    expected_code = _derive_challenge_code(secret, str(chal.get("nonce", "")), str(chal.get("binding_hash", "")))
    if not hmac.compare_digest(expected_code, code) or int(chal.get("uid", -2)) != _current_uid():
        _check_and_bump_rate_limit(chal_dir, now_ts, record_failure=True)
        raise AllowOnceError("Challenge integrity check failed; refusing approval.")

    # Enforce effective policy allow_once.enabled and allow_once.max_ttl_seconds
    guard_path = Path(__file__).resolve().parent / "global-harness-guard.py"
    if guard_path.is_file():
        gspec = importlib.util.spec_from_file_location("_harness_ao_guard_pol", guard_path)
        if gspec and gspec.loader:
            gmod = importlib.util.module_from_spec(gspec)
            sys.modules[gspec.name] = gmod
            gspec.loader.exec_module(gmod)
            pol, pol_err = gmod.load_effective_policy(default_cwd=str(chal.get("cwd") or "."))
            if pol_err or pol is None:
                raise AllowOnceError(f"Effective policy error; refusing allow-once: {pol_err}")
            if not pol.allow_once.enabled:
                raise AllowOnceError("allow_once is disabled by effective policy.")
            if ttl > pol.allow_once.max_ttl_seconds:
                raise AllowOnceError(
                    f"Requested TTL {ttl}s exceeds effective policy allow_once.max_ttl_seconds ({pol.allow_once.max_ttl_seconds}s)."
                )

    user_echo = _read_human_confirmation(chal) if confirm_input is None else confirm_input
    if user_echo != str(chal.get("command", "")):
        _check_and_bump_rate_limit(chal_dir, now_ts, record_failure=True)
        _record_allow_once_audit(
            event="ALLOW_ONCE_DENIED",
            decision="deny",
            rule_id="core.allow_once.confirmation-mismatch",
            repo_root=str(chal.get("repo_root", "")),
            raw_command=str(chal.get("command", "")),
            state_root=sroot,
        )
        raise AllowOnceError("Command confirmation did not match exact blocked command bytes.")

    token: dict[str, Any] = {
        "schema_version": HARNESS_SCHEMA_VERSION,
        "code": code,
        "binding_hash": chal["binding_hash"],
        "repo_root": chal["repo_root"],
        "cwd": chal["cwd"],
        "command": chal["command"],
        "rule_id": chal["rule_id"],
        "uid": chal["uid"],
        "approved_at": now_ts,
        "expires_at": now_ts + ttl,
    }
    token["hmac"] = _sign_token(secret, token)

    tok_path = app_dir / f"{chal['binding_hash']}.json"
    _write_secure_json(tok_path, token)
    chal_path.unlink(missing_ok=True)
    return tok_path


def try_consume_approval(
    *,
    repo_root: str,
    cwd: str,
    command: str,
    rule_id: str,
    now: Optional[float] = None,
    state_root: Optional[str | Path] = None,
) -> Optional[dict[str, Any]]:
    """Atomically verify and consume a matching single-use approval token (flock + unlink)."""
    sroot = _state_root(state_root)
    audit_mod = _import_audit_mod()
    app_dir = audit_mod.ensure_secure_state_subdir("approvals", state_root=sroot, create=False)
    if not app_dir.exists():
        return None

    c_repo = _canonical_path(repo_root)
    c_cwd = _canonical_path(cwd)
    uid = _current_uid()
    binding_hash = compute_binding_hash(repo_root=c_repo, cwd=c_cwd, command=command, rule_id=rule_id, uid=uid)
    tok_path = app_dir / f"{binding_hash}.json"
    if not tok_path.exists() and not tok_path.is_symlink():
        return None

    lock_fd = _acquire_exclusive_lock(app_dir / ".consume.lock")
    try:
        if not tok_path.exists() and not tok_path.is_symlink():
            return None
        if not _verify_secure_file(tok_path):
            _record_allow_once_audit(
                event="ALLOW_ONCE_DENIED",
                decision="deny",
                rule_id="core.allow_once.unsafe-token-file",
                repo_root=c_repo,
                raw_command=command,
                state_root=sroot,
            )
            return None

        secret = _load_or_create_install_secret(sroot)
        raw_txt = tok_path.read_text(encoding="utf-8")
        tok = json.loads(raw_txt)

        # Atomic claim: rename + unlink inside lock BEFORE validating/returning allow
        claimed_path = app_dir / f".claimed-{binding_hash}-{os.getpid()}-{secrets.token_hex(4)}.json"
        try:
            os.replace(tok_path, claimed_path)
        except FileNotFoundError:
            return None
        finally:
            claimed_path.unlink(missing_ok=True)

        now_ts = time.time() if now is None else float(now)
        expected_hmac = _sign_token(secret, tok)
        if not hmac.compare_digest(expected_hmac, str(tok.get("hmac", ""))):
            _record_allow_once_audit(
                event="ALLOW_ONCE_DENIED",
                decision="deny",
                rule_id="core.allow_once.invalid-hmac",
                repo_root=c_repo,
                raw_command=command,
                state_root=sroot,
            )
            return None

        if float(tok.get("expires_at", 0)) < now_ts:
            _record_allow_once_audit(
                event="ALLOW_ONCE_DENIED",
                decision="deny",
                rule_id="core.allow_once.expired",
                repo_root=c_repo,
                raw_command=command,
                state_root=sroot,
            )
            return None

        if (
            tok.get("binding_hash") != binding_hash
            or tok.get("command") != command
            or tok.get("repo_root") != c_repo
            or tok.get("cwd") != c_cwd
            or tok.get("rule_id") != rule_id
            or int(tok.get("uid", -2)) != uid
        ):
            _record_allow_once_audit(
                event="ALLOW_ONCE_DENIED",
                decision="deny",
                rule_id="core.allow_once.binding-mismatch",
                repo_root=c_repo,
                raw_command=command,
                state_root=sroot,
            )
            return None

        return tok
    finally:
        _release_lock(lock_fd)


def check_or_issue_challenge(
    *,
    repo_root: str,
    cwd: str,
    command: str,
    rule_id: str,
    reason: str,
    harness: str,
    session_id: str,
    challenge_ttl_seconds: int = DEFAULT_CHALLENGE_TTL,
    state_root: Optional[str] = None,
) -> tuple[str, str, Optional[dict[str, Any]]]:
    """Guard hook seam: consume matching approval token or issue a fresh 6-char challenge code."""
    consumed = try_consume_approval(
        repo_root=repo_root,
        cwd=cwd,
        command=command,
        rule_id=rule_id,
        state_root=state_root,
    )
    if consumed is not None:
        return (
            "allow",
            "",
            {
                "event_override": "ALLOW_ONCE_OVERRIDE",
                "exempted_by": f"allow-once:{consumed['code']}",
                "rule_id": rule_id,
            },
        )

    code = issue_challenge(
        repo_root=repo_root,
        cwd=cwd,
        command=command,
        rule_id=rule_id,
        challenge_ttl_seconds=challenge_ttl_seconds,
        state_root=state_root,
    )
    hint = f"{reason} (break-glass: run 'harness-kit allow-once {code}' in an interactive terminal)"
    return "deny", hint, None


def _parse_ttl(raw: str) -> int:
    s = (raw or "").strip().lower()
    if s.endswith("s"):
        return int(s[:-1])
    if s.endswith("m"):
        return int(s[:-1]) * 60
    return int(s)


def cli_main(argv: list[str] | None = None) -> int:
    if sys.platform == "win32":
        sys.stderr.write("Error: harness-kit allow-once is unsupported on Windows; failing closed.\n")
        return 2

    parser = argparse.ArgumentParser(
        prog="harness-kit allow-once",
        description="Mint a single-use, time-boxed local break-glass approval token for a blocked command.",
    )
    parser.add_argument("code", help="6-character challenge code emitted by global-harness-guard.")
    parser.add_argument("--ttl", default="60s", help="Approval token lifetime (10s..300s, default: 60s).")
    ns = parser.parse_args(argv)

    try:
        ttl_s = _parse_ttl(ns.ttl)
    except ValueError:
        sys.stderr.write(f"Error: invalid --ttl value {ns.ttl!r} (examples: 60s, 2m).\n")
        return 2

    try:
        tok_path = approve_challenge(ns.code, ttl_seconds=ttl_s, require_tty=True)
    except (AllowOnceError, OSError) as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 2

    sys.stdout.write(
        f"Approved single-use token (valid {ttl_s}s) at {tok_path}. Re-run the exact blocked command once.\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(cli_main())
