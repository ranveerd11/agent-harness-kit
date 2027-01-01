#!/usr/bin/env python3
"""Centralized team policy bundle sync for agent-harness-kit (Sprint 2 Workstream 2.4).

Security invariants (Checkpoint 1 Advisor B6):
- Strict URL allowlist: only https:// and ssh:// (or git@host:path). Rejects ext::,
  file://, http://, leading '-', whitespace/newlines, and protocol-override flags.
- Pinned immutable commit SHA required by default (--allow-tag resolves and records
  the exact SHA; CI mode enforces 40-char/64-char hex SHA).
- Hardened Git fetch: scrubbed GIT_* env, GIT_CONFIG_NOSYSTEM=1, GIT_CONFIG_GLOBAL=/dev/null,
  core.hooksPath=/dev/null, core.fsmonitor=false, submodule.recurse=false,
  protocol.ext.allow=never, and '--' before URL.
- Strict untrusted-bundle validation: allowlist of data-only filenames (never scripts or
  guard/siblings), zero symlinks, zero '..'/absolute paths, <=64 KiB file size cap,
  mandatory harness_scan.py scan (fails closed on any finding), and policy schema check.
- Monotonic tighten-only policy merge: unions packs and deny/ask rules; refuses weakening
  audit, circuit_breaker, sandbox, allow_once, or sync settings.
- Concurrency lock, 0700 backup under sync-backups/, automatic rollback on mid-apply
  failure, and SYNC event logging to the SHA-256 hash-chained audit log.

Zero external Python runtime dependencies (stdlib only, Python >= 3.9).
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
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

ALLOWED_BUNDLE_FILES = frozenset(
    {
        "policy.yaml",
        "policy.yml",
        "policy.toml",
        "policy.json",
        "AGENTS.md",
        "mcp-pins.json",
        "bundle.json",
        "README.md",
        "LICENSE",
    }
)
POLICY_FILENAMES = ("policy.yaml", "policy.yml", "policy.toml", "policy.json")
MAX_BUNDLE_FILE_BYTES = 65536
SHA_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
SAFE_TAG_RE = re.compile(r"^[A-Za-z0-9._/@+-]{1,128}$")
HTTPS_SSH_URL_RE = re.compile(r"^(?:https://|ssh://|git@[A-Za-z0-9._-]+:)[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+$")


class SyncError(RuntimeError):
    """Raised when team policy sync validation, fetch, scan, or merge fails closed."""


def _import_sibling(mod_name: str, filename: str) -> Any:
    cand = Path(__file__).resolve().parent / filename
    if not cand.is_file():
        raise SyncError(f"Required sibling {filename} missing: {cand}")
    spec = importlib.util.spec_from_file_location(f"_harness_sync_{mod_name}", cand)
    if not spec or not spec.loader:
        raise SyncError(f"Unable to load sibling {filename}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    if getattr(mod, "HARNESS_SCHEMA_VERSION", None) != HARNESS_SCHEMA_VERSION:
        raise SyncError(f"Sibling {filename} schema version mismatch")
    return mod


def validate_sync_url(url: str) -> str:
    cleaned = (url or "").strip()
    if not cleaned or any(ch in cleaned for ch in ("\n", "\r", "\t", " ")):
        raise SyncError(f"Invalid sync URL (empty or contains whitespace): {url!r}")
    if cleaned.startswith("-"):
        raise SyncError(f"Refusing sync URL starting with '-': {url!r}")
    low = cleaned.lower()
    if low.startswith(("ext::", "file://", "http://", "fd::", "git://")):
        raise SyncError(f"Disallowed sync URL scheme (only https:// and ssh:// allowed): {url!r}")
    if not HTTPS_SSH_URL_RE.match(cleaned):
        raise SyncError(f"Unsupported or malformed sync URL: {url!r}")
    return cleaned


def validate_ref(ref: str, *, require_sha: bool = True) -> str:
    cleaned = (ref or "").strip()
    if not cleaned or cleaned.startswith("-") or any(ch in cleaned for ch in ("\n", "\r", "\t", " ")):
        raise SyncError(f"Invalid git ref: {ref!r}")
    if require_sha:
        if not SHA_RE.match(cleaned):
            raise SyncError(
                f"Sync ref {ref!r} must be a pinned 40-char (or 64-char) lowercase hex commit SHA "
                "(pass --allow-tag to resolve an annotated tag to its SHA)."
            )
    else:
        if not SAFE_TAG_RE.match(cleaned) or ".." in cleaned:
            raise SyncError(f"Unsafe tag/ref syntax: {ref!r}")
    return cleaned


def _clean_git_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for k, v in os.environ.items():
        if k.startswith("GIT_"):
            continue
        env[k] = v
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _run_hardened_git(args: list[str], *, cwd: Path, allow_local: bool = False) -> subprocess.CompletedProcess[str]:
    proto_cfg = ["-c", "protocol.file.allow=always"] if allow_local else ["-c", "protocol.file.allow=never"]
    cmd = [
        "git",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "submodule.recurse=false",
        "-c",
        "protocol.ext.allow=never",
        *proto_cfg,
        *args,
    ]
    return subprocess.run(cmd, cwd=str(cwd), env=_clean_git_env(), capture_output=True, text=True, check=True)


def _fetch_bundle_to_temp(url: str, ref: str, *, work_dir: Path, allow_local: bool = False) -> str:
    """Fetch pinned ref into isolated work_dir with hooks/submodules disabled; return resolved SHA."""
    _run_hardened_git(["init", "-q"], cwd=work_dir, allow_local=allow_local)
    try:
        _run_hardened_git(["fetch", "--depth", "1", "--no-tags", "--", url, ref], cwd=work_dir, allow_local=allow_local)
    except subprocess.CalledProcessError as exc:
        raise SyncError(f"Failed to fetch bundle ref '{ref}' from '{url}': {exc.stderr.strip()}") from exc
    sha = _run_hardened_git(["rev-parse", "FETCH_HEAD^{commit}"], cwd=work_dir, allow_local=allow_local).stdout.strip()
    if not SHA_RE.match(sha):
        raise SyncError(f"Resolved commit SHA is invalid: {sha!r}")
    _run_hardened_git(["checkout", "-q", "--detach", sha], cwd=work_dir, allow_local=allow_local)
    return sha


def _validate_untrusted_bundle(bundle_dir: Path) -> dict[str, Path]:
    """Validate bundle contents strictly against data-only allowlist, symlink/size limits, and harness_scan."""
    found: dict[str, Path] = {}
    for root, dirs, files in os.walk(bundle_dir, topdown=True, followlinks=False):
        cur = Path(root)
        # Skip .git metadata directory inside fetched checkout
        dirs[:] = [d for d in dirs if d != ".git"]
        for d in dirs:
            dp = cur / d
            if dp.is_symlink():
                raise SyncError(f"Bundle contains disallowed symlink directory: {dp.relative_to(bundle_dir)}")
            raise SyncError(f"Bundle contains disallowed subdirectory '{dp.relative_to(bundle_dir)}' (only flat data files permitted).")

        for fname in files:
            fp = cur / fname
            rel = fp.relative_to(bundle_dir).as_posix()
            st = os.lstat(fp)
            if stat.S_ISLNK(st.st_mode):
                raise SyncError(f"Bundle contains disallowed symlink: {rel}")
            if not stat.S_ISREG(st.st_mode):
                raise SyncError(f"Bundle contains non-regular file: {rel}")
            if fname not in ALLOWED_BUNDLE_FILES:
                raise SyncError(f"Bundle contains disallowed file '{rel}' (only policy/AGENTS/mcp-pins data files allowed).")
            if st.st_size > MAX_BUNDLE_FILE_BYTES:
                raise SyncError(f"Bundle file '{rel}' exceeds maximum allowed size ({MAX_BUNDLE_FILE_BYTES} bytes).")
            found[fname] = fp

    # Run offline static supply-chain scanner over bundle directory
    scan_mod = _import_sibling("scan", "harness_scan.py")
    findings = scan_mod.scan_repository(bundle_dir)
    if findings:
        parts = []
        for f in findings[:5]:
            if isinstance(f, dict):
                parts.append(f"{f.get('severity', '?')}:{f.get('category', '?')}:{f.get('file', f.get('path', '?'))}")
            else:
                parts.append(f"{getattr(f, 'severity', '?')}:{getattr(f, 'category', '?')}:{getattr(f, 'path', '?')}")
        summary = "; ".join(parts)
        raise SyncError(f"Bundle failed harness_scan security check ({len(findings)} finding(s): {summary}).")
    return found


def _merge_policy_dicts_monotonically(existing: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    """Strictly tighten-only merge of two validated policy v1 dicts; fails closed on any weakening."""
    merged: dict[str, Any] = {"version": 1}

    # Packs: union
    packs = sorted(set(existing.get("packs") or []) | set(incoming.get("packs") or []))
    if packs:
        merged["packs"] = packs

    # Deny & Ask: union of lists
    for section, subkeys in (("deny", ("commands", "paths", "protected_branches")), ("ask", ("commands", "paths"))):
        ex_s = existing.get(section) or {}
        in_s = incoming.get(section) or {}
        out_s: dict[str, list[str]] = {}
        for k in subkeys:
            vals = list(dict.fromkeys([*(ex_s.get(k) or []), *(in_s.get(k) or [])]))
            if vals:
                out_s[k] = vals
        if out_s:
            merged[section] = out_s

    # Preserve existing global allow_safe_exceptions, reject incoming attempts to widen exceptions
    in_exc = incoming.get("allow_safe_exceptions") or {}
    if any(bool(in_exc.get(k)) for k in ("commands", "paths", "allowed_branches", "pack_rules")):
        raise SyncError("Monotonicity violation: synced bundle cannot introduce or widen 'allow_safe_exceptions'.")
    if existing.get("allow_safe_exceptions"):
        merged["allow_safe_exceptions"] = existing["allow_safe_exceptions"]

    # Audit: check against effective defaults (enabled=True, hash_chain=True, required=False)
    ex_aud = existing.get("audit") or {}
    in_aud = incoming.get("audit") or {}
    out_aud: dict[str, Any] = dict(ex_aud)
    audit_defaults = {"enabled": True, "hash_chain": True, "required": False}
    for k, default_val in audit_defaults.items():
        if k in in_aud:
            eff_existing = bool(ex_aud.get(k, default_val))
            if eff_existing is True and in_aud[k] is False:
                raise SyncError(f"Monotonicity violation: synced bundle cannot weaken audit.{k} from True to False.")
            out_aud[k] = bool(eff_existing or in_aud[k])
    if out_aud:
        merged["audit"] = out_aud

    # Circuit breaker: check against effective default (enabled=True)
    ex_cb = existing.get("circuit_breaker") or {}
    in_cb = incoming.get("circuit_breaker") or {}
    out_cb: dict[str, Any] = dict(ex_cb)
    if "enabled" in in_cb:
        eff_cb_enabled = bool(ex_cb.get("enabled", True))
        if eff_cb_enabled is True and in_cb["enabled"] is False:
            raise SyncError("Monotonicity violation: synced bundle cannot disable circuit_breaker.")
        out_cb["enabled"] = bool(eff_cb_enabled or in_cb["enabled"])
    if "mode" in in_cb:
        if ex_cb.get("mode") == "enforce" and in_cb["mode"] == "advisory":
            raise SyncError("Monotonicity violation: synced bundle cannot downgrade circuit_breaker.mode.")
        out_cb["mode"] = "enforce" if (ex_cb.get("mode") == "enforce" or in_cb["mode"] == "enforce") else in_cb["mode"]
    for k in ("command_thrash_limit", "edit_churn_limit"):
        if k in in_cb:
            out_cb[k] = min(ex_cb[k], in_cb[k]) if k in ex_cb else in_cb[k]
    if "window_seconds" in in_cb:
        out_cb["window_seconds"] = max(ex_cb["window_seconds"], in_cb["window_seconds"]) if "window_seconds" in ex_cb else in_cb["window_seconds"]
    if out_cb:
        merged["circuit_breaker"] = out_cb

    # Sandbox: check against effective default (network='off', required=False)
    net_rank = {"off": 0, "allowlist": 1, "on": 2}
    ex_sb = existing.get("sandbox") or {}
    in_sb = incoming.get("sandbox") or {}
    out_sb: dict[str, Any] = dict(ex_sb)
    if "required" in in_sb:
        if ex_sb.get("required") is True and in_sb["required"] is False:
            raise SyncError("Monotonicity violation: synced bundle cannot set sandbox.required=False.")
        out_sb["required"] = bool(ex_sb.get("required") or in_sb["required"])
    if "network" in in_sb:
        eff_net = str(ex_sb.get("network", "off"))
        if net_rank[in_sb["network"]] > net_rank[eff_net]:
            raise SyncError(
                f"Monotonicity violation: synced bundle cannot widen sandbox.network from '{eff_net}' to '{in_sb['network']}'."
            )
        out_sb["network"] = in_sb["network"]
    if "backend" in in_sb and "backend" not in ex_sb:
        out_sb["backend"] = in_sb["backend"]
    if "allowed_domains" in in_sb:
        if "allowed_domains" in ex_sb:
            extra_d = set(in_sb["allowed_domains"]) - set(ex_sb["allowed_domains"])
            if extra_d:
                raise SyncError(f"Monotonicity violation: synced bundle cannot widen sandbox.allowed_domains ({sorted(extra_d)}).")
            out_sb["allowed_domains"] = [d for d in ex_sb["allowed_domains"] if d in set(in_sb["allowed_domains"])]
        else:
            out_sb["allowed_domains"] = list(in_sb["allowed_domains"])
    if out_sb:
        merged["sandbox"] = out_sb

    # Allow-once: cannot re-enable or raise TTLs
    ex_ao = existing.get("allow_once") or {}
    in_ao = incoming.get("allow_once") or {}
    out_ao: dict[str, Any] = dict(ex_ao)
    if "enabled" in in_ao:
        if ex_ao.get("enabled") is False and in_ao["enabled"] is True:
            raise SyncError("Monotonicity violation: synced bundle cannot re-enable allow_once.")
        out_ao["enabled"] = bool(in_ao["enabled"])
    for k in ("max_ttl_seconds", "challenge_ttl_seconds"):
        if k in in_ao:
            if k in ex_ao and in_ao[k] > ex_ao[k]:
                raise SyncError(f"Monotonicity violation: synced bundle cannot raise allow_once.{k}.")
            out_ao[k] = min(ex_ao[k], in_ao[k]) if k in ex_ao else in_ao[k]
    if out_ao:
        merged["allow_once"] = out_ao

    # Undo section: tighten bounds with min(), never disable auto_snapshot
    ex_undo = existing.get("undo") or {}
    in_undo = incoming.get("undo") or {}
    out_undo: dict[str, Any] = dict(ex_undo)
    if "auto_snapshot" in in_undo:
        if ex_undo.get("auto_snapshot") is True and in_undo["auto_snapshot"] is False:
            raise SyncError("Monotonicity violation: synced bundle cannot set undo.auto_snapshot=False.")
        out_undo["auto_snapshot"] = bool(ex_undo.get("auto_snapshot") or in_undo["auto_snapshot"])
    for k in ("max_snapshots", "max_age_days", "max_bytes"):
        if k in in_undo:
            out_undo[k] = min(ex_undo[k], in_undo[k]) if k in ex_undo else in_undo[k]
    if out_undo:
        merged["undo"] = out_undo

    # Sync section: require_sha defaults to True; allowed_urls cannot widen
    ex_sync = existing.get("sync") or {}
    in_sync = incoming.get("sync") or {}
    out_sync: dict[str, Any] = dict(ex_sync)
    if "require_sha" in in_sync:
        eff_req_sha = bool(ex_sync.get("require_sha", True))
        if eff_req_sha is True and in_sync["require_sha"] is False:
            raise SyncError("Monotonicity violation: synced bundle cannot set sync.require_sha=False.")
        out_sync["require_sha"] = bool(eff_req_sha or in_sync["require_sha"])
    if "allowed_urls" in in_sync:
        if "allowed_urls" in ex_sync:
            extra_u = set(in_sync["allowed_urls"]) - set(ex_sync["allowed_urls"])
            if extra_u:
                raise SyncError("Monotonicity violation: synced bundle cannot widen sync.allowed_urls.")
            out_sync["allowed_urls"] = [u for u in ex_sync["allowed_urls"] if u in set(in_sync["allowed_urls"])]
        else:
            out_sync["allowed_urls"] = list(in_sync["allowed_urls"])
    if out_sync:
        merged["sync"] = out_sync

    return merged


def _record_sync_audit(*, decision: str, rule_id: str, url: str, sha: str, state_root: Optional[Path] = None) -> None:
    try:
        audit_mod = _import_sibling("audit", "harness_audit.py")
        audit_file = str(state_root / "audit.jsonl") if state_root is not None else None
        audit_mod.record_audit_event(
            event="SYNC",
            harness="cli",
            repo_root="",
            session_id=os.environ.get("HFY_SESSION_ID", ""),
            tier_role=os.environ.get("HFY_TIER_ROLE", ""),
            tool_name="harness-kit.sync",
            raw_command=f"harness-kit sync --from {url} --ref {sha}",
            decision=decision,
            rule_id=rule_id,
            latency_ms=0.0,
            audit_file=audit_file,
        )
    except Exception as exc:
        sys.stderr.write(f"Warning: sync audit logging unavailable: {exc}\n")


def sync_bundle(
    *,
    url: str,
    ref: str,
    require_sha: bool = True,
    dry_run: bool = False,
    _allow_local_for_test: bool = False,
) -> dict[str, Any]:
    """Fetch, scan, validate, monotonically merge, and atomically apply a pinned org policy bundle."""
    guard_mod = _import_sibling("guard", "global-harness-guard.py")
    audit_mod = _import_sibling("audit", "harness_audit.py")
    sroot = audit_mod.resolve_state_dir()
    backups_root = audit_mod.ensure_secure_state_subdir("sync-backups", state_root=sroot, create=True)

    # Enforce existing global policy sync.require_sha and sync.allowed_urls BEFORE fetching
    eff_pol, eff_err = guard_mod.load_effective_policy()
    if eff_err or eff_pol is None:
        raise SyncError(f"Existing policy invalid; refusing sync: {eff_err}")
    effective_require_sha = bool(require_sha or eff_pol.sync.require_sha)

    if not _allow_local_for_test:
        validate_sync_url(url)
        if eff_pol.sync.allowed_urls:
            import fnmatch

            def _url_allowed(candidate: str, pattern: str) -> bool:
                if any(ch in pattern for ch in ("*", "?", "[")):
                    return fnmatch.fnmatch(candidate, pattern)
                if pattern.endswith("/"):
                    return candidate.startswith(pattern)
                return candidate == pattern or candidate.startswith(pattern + "/")

            if not any(_url_allowed(url, pat) for pat in eff_pol.sync.allowed_urls):
                raise SyncError(f"Sync URL '{url}' is not permitted by policy sync.allowed_urls.")
    validate_ref(ref, require_sha=effective_require_sha)

    home = Path.home().expanduser().resolve(strict=False)
    xdg_cfg = Path(os.environ.get("XDG_CONFIG_HOME") or (home / ".config")).expanduser().resolve(strict=False)
    cfg_dir = xdg_cfg / "agent-harness-kit"
    cfg_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    resolved_sha = ref
    try:
        with tempfile.TemporaryDirectory(prefix="harness-sync-") as tmp_dir:
            os.chmod(tmp_dir, 0o700)
            bundle_dir = Path(tmp_dir) / "bundle"
            bundle_dir.mkdir(mode=0o700)
            resolved_sha = _fetch_bundle_to_temp(url, ref, work_dir=bundle_dir, allow_local=_allow_local_for_test)
            found = _validate_untrusted_bundle(bundle_dir)

            # Parse & validate incoming policy file if present
            incoming_pol_files = [found[n] for n in POLICY_FILENAMES if n in found]
            if len(incoming_pol_files) > 1:
                raise SyncError("Bundle contains multiple policy files; keep only one.")
            incoming_raw: dict[str, Any] = {"version": 1}
            if incoming_pol_files:
                raw, err = guard_mod._parse_policy_file(incoming_pol_files[0])
                if err or raw is None:
                    raise SyncError(f"Invalid policy in bundle: {err}")
                _, verr = guard_mod._validate_and_compile_policy(raw, is_repo_local=False, source=str(incoming_pol_files[0]))
                if verr:
                    raise SyncError(f"Bundle policy failed schema validation: {verr}")
                incoming_raw = raw

            # Validate mcp-pins.json if present
            mcp_pins_data: Optional[dict[str, Any]] = None
            if "mcp-pins.json" in found:
                try:
                    parsed = json.loads(found["mcp-pins.json"].read_text(encoding="utf-8"))
                    if not isinstance(parsed, dict):
                        raise SyncError("mcp-pins.json must be a JSON object.")
                    mcp_pins_data = parsed
                except json.JSONDecodeError as exc:
                    raise SyncError(f"Malformed mcp-pins.json in bundle: {exc}") from exc

            # Acquire exclusive sync lock before reading/writing config dir
            lock_fd: Optional[int] = None
            if fcntl is not None:
                lock_path = backups_root / ".sync.lock"
                lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
            try:
                existing_pol_files = [cfg_dir / n for n in POLICY_FILENAMES if (cfg_dir / n).is_file()]
                if len(existing_pol_files) > 1:
                    raise SyncError("Multiple existing global policy files found; resolve before syncing.")
                existing_raw: dict[str, Any] = {"version": 1}
                if existing_pol_files:
                    eraw, eerr = guard_mod._parse_policy_file(existing_pol_files[0])
                    if eerr or eraw is None:
                        raise SyncError(f"Existing global policy is invalid: {eerr}")
                    existing_raw = eraw

                merged_policy = _merge_policy_dicts_monotonically(existing_raw, incoming_raw)
                _, merr = guard_mod._validate_and_compile_policy(merged_policy, is_repo_local=False, source="merged-sync-policy")
                if merr:
                    raise SyncError(f"Merged policy failed validation: {merr}")

                if dry_run:
                    return {
                        "dry_run": True,
                        "url": url,
                        "resolved_sha": resolved_sha,
                        "merged_policy": merged_policy,
                        "files": sorted(found.keys()),
                    }

                # Backup existing config dir files before apply
                ts_tag = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                bak_dir = backups_root / ts_tag
                bak_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
                backed_up: list[str] = []
                for item in cfg_dir.iterdir():
                    if item.is_file() and not item.is_symlink():
                        shutil.copy2(item, bak_dir / item.name)
                        backed_up.append(item.name)

                created_paths: list[Path] = []
                backed_up_set = set(backed_up)
                try:
                    # Remove old non-json policy formats so only canonical merged policy.json exists
                    for old_p in existing_pol_files:
                        if old_p.name != "policy.json":
                            old_p.unlink()
                    pol_dst = cfg_dir / "policy.json"
                    pol_dst.write_text(json.dumps(merged_policy, indent=2) + "\n", encoding="utf-8")
                    created_paths.append(pol_dst)
                    if "AGENTS.md" in found:
                        ag_dst = cfg_dir / "org-AGENTS.md"
                        ag_dst.write_text(found["AGENTS.md"].read_text(encoding="utf-8"), encoding="utf-8")
                        created_paths.append(ag_dst)
                    if mcp_pins_data is not None:
                        mcp_dst = cfg_dir / "mcp-pins.json"
                        mcp_dst.write_text(json.dumps(mcp_pins_data, indent=2) + "\n", encoding="utf-8")
                        created_paths.append(mcp_dst)
                    sync_state = {
                        "schema_version": HARNESS_SCHEMA_VERSION,
                        "source_url": url,
                        "requested_ref": ref,
                        "resolved_sha": resolved_sha,
                        "synced_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "backup_dir": str(bak_dir),
                    }
                    st_dst = cfg_dir / "sync-state.json"
                    st_dst.write_text(json.dumps(sync_state, indent=2) + "\n", encoding="utf-8")
                    created_paths.append(st_dst)
                except Exception as exc:
                    # Remove newly created files not in backup, then restore backup cleanly
                    for cp in created_paths:
                        if cp.name not in backed_up_set:
                            cp.unlink(missing_ok=True)
                    for name in backed_up:
                        shutil.copy2(bak_dir / name, cfg_dir / name)
                    raise SyncError(f"Mid-apply failure (rolled back cleanly): {exc}") from exc
            finally:
                if lock_fd is not None:
                    try:
                        fcntl.flock(lock_fd, fcntl.LOCK_UN)
                    finally:
                        os.close(lock_fd)

        _record_sync_audit(decision="allow", rule_id="core.sync.apply", url=url, sha=resolved_sha, state_root=sroot)
        return {
            "dry_run": False,
            "url": url,
            "resolved_sha": resolved_sha,
            "config_dir": str(cfg_dir),
            "files": sorted(found.keys()),
        }
    except SyncError:
        _record_sync_audit(decision="deny", rule_id="core.sync.rejected", url=url, sha=resolved_sha, state_root=sroot)
        raise


def cli_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="harness-kit sync",
        description="Pull and monotonically merge a pinned team policy bundle from a Git repository.",
    )
    parser.add_argument("--from", dest="from_url", required=True, help="Git repository URL (https:// or ssh://).")
    parser.add_argument("--ref", required=True, help="Pinned 40-char commit SHA (or tag with --allow-tag).")
    parser.add_argument("--allow-tag", action="store_true", help="Allow resolving a Git tag to its commit SHA.")
    parser.add_argument("--dry-run", action="store_true", help="Validate and preview merge without writing files.")
    ns = parser.parse_args(argv)

    try:
        res = sync_bundle(url=ns.from_url, ref=ns.ref, require_sha=not ns.allow_tag, dry_run=ns.dry_run)
    except (SyncError, OSError) as exc:
        sys.stderr.write(f"Sync failed (fail-closed): {exc}\n")
        return 2

    if res["dry_run"]:
        sys.stdout.write(f"[DRY-RUN] Verified bundle at {res['resolved_sha']} ({', '.join(res['files'])}).\n")
    else:
        sys.stdout.write(
            f"Synced team policy bundle {res['resolved_sha']} into {res['config_dir']} ({', '.join(res['files'])}).\n"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(cli_main())
