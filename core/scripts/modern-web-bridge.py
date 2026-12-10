#!/usr/bin/env python3
"""Antigravity CLI Native Modern Web Guidance Bridge (Tier 0).

Executes modern-web-guidance locally (search, retrieve, list, legacy-scan) with:
- Telemetry opt-out enforced (DISABLE_TELEMETRY=1)
- Strict subcommand allowlist (search, retrieve, list, legacy-scan)
- Strict flag & single-positional validation + sensitive-directory protection on legacy-scan
- Full SHA-256 integrity verification across all files in .mwg.lock.json
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

MWG_ROOT = Path.home() / ".agents" / "skills" / "modern-web-guidance"
MWG_BIN = MWG_ROOT / "modern-web.mjs"
MWG_LOCK = MWG_ROOT / ".mwg.lock.json"

ALLOWED_SUBCOMMANDS = frozenset({"search", "retrieve", "list", "legacy-scan"})
ALLOWED_LEGACY_SCAN_BOOL_FLAGS = frozenset({"--json", "--include-docs-and-tests", "-h", "--help"})
FORBIDDEN_SCAN_DIRS = frozenset(
    {".ssh", ".aws", ".gnupg", ".gemini", ".openqodex", ".claude", ".config", ".kube", ".docker", ".agents"}
)


def verify_integrity(root: Path = MWG_ROOT) -> str | None:
    bin_path = root / "modern-web.mjs"
    lock_path = root / ".mwg.lock.json"
    if not bin_path.is_file() or not lock_path.is_file():
        return f"Missing modern-web-guidance binary or lockfile in {root}"
    try:
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
        files = lock.get("files")
        if not isinstance(files, dict) or "modern-web.mjs" not in files:
            return "Lockfile missing 'files' map or 'modern-web.mjs' entry"
        for rel_name, expected_hash in files.items():
            fpath = root / rel_name
            if not fpath.is_file():
                return f"Locked file missing: {rel_name}"
            actual_hash = hashlib.sha256(fpath.read_bytes()).hexdigest()
            if actual_hash != expected_hash:
                return f"SHA-256 mismatch for {rel_name}: expected {expected_hash}, got {actual_hash}"
    except Exception as exc:
        return f"Integrity check error: {exc}"
    return None


def validate_legacy_scan_args(args: list[str], cwd: Path) -> tuple[bool, str]:
    positionals: list[str] = []
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok == "--guide":
            if idx + 1 >= len(args) or args[idx + 1].startswith("-"):
                return False, "Flag '--guide' requires a guide ID argument."
            idx += 2
            continue
        if tok.startswith("--guide="):
            if not tok.split("=", 1)[1]:
                return False, "Flag '--guide=' requires a guide ID argument."
            idx += 1
            continue
        if tok in ALLOWED_LEGACY_SCAN_BOOL_FLAGS:
            idx += 1
            continue
        if tok.startswith("-"):
            return False, f"Unknown or disallowed legacy-scan flag: '{tok}'."
        positionals.append(tok)
        idx += 1

    if len(positionals) > 1:
        return False, f"legacy-scan accepts at most 1 path argument, got {len(positionals)}: {positionals}"

    if positionals:
        cand = Path(positionals[0]).expanduser()
        target = (cand if cand.is_absolute() else (cwd / cand)).resolve()
    else:
        target = cwd.resolve()

    home = Path.home().resolve()
    if target == Path("/") or target == home:
        return False, f"Refusing unbounded legacy-scan on root or home directory '{target}'; specify a project directory."

    for part in target.parts:
        if part in FORBIDDEN_SCAN_DIRS:
            return False, f"Refusing legacy-scan inside protected configuration directory '{part}'."

    if not target.exists():
        return False, f"Scan target does not exist: {target}"
    return True, ""


def main(argv: list[str] | None = None) -> int:
    args = list(argv if argv is not None else sys.argv[1:])
    if not args or args[0] in {"-h", "--help"}:
        sys.stderr.write(
            "Usage:\n"
            "  tier-dispatch.sh web-guidance search \"<query>\" [--skill-version <ver>]\n"
            "  tier-dispatch.sh web-guidance retrieve \"<id1,id2>\"\n"
            "  tier-dispatch.sh web-guidance list\n"
            "  tier-dispatch.sh web-guidance legacy-scan <project-path> [--json] [--guide <id>]\n"
        )
        return 0 if args else 2

    subcmd = args[0]
    rest = args[1:]
    if subcmd not in ALLOWED_SUBCOMMANDS:
        sys.stderr.write(
            f"Error: Disallowed web-guidance subcommand '{subcmd}'. Allowed: {', '.join(sorted(ALLOWED_SUBCOMMANDS))}.\n"
        )
        return 2

    err = verify_integrity(MWG_ROOT)
    if err:
        sys.stderr.write(f"Error: {err}\n")
        return 2

    cwd = Path.cwd().resolve()
    if subcmd == "legacy-scan":
        ok, reason = validate_legacy_scan_args(rest, cwd)
        if not ok:
            sys.stderr.write(f"Error: {reason}\n")
            return 2

    env = {
        **os.environ,
        "DISABLE_TELEMETRY": "1",
        "ANTIGRAVITY_AGENT": "1",
    }

    try:
        proc = subprocess.run(
            ["node", str(MWG_ROOT / "modern-web.mjs"), subcmd, *rest],
            cwd=str(cwd),
            stdin=subprocess.DEVNULL,
            text=True,
            capture_output=True,
            env=env,
            timeout=60,
        )
    except subprocess.TimeoutExpired:
        sys.stderr.write(f"Error: modern-web-guidance {subcmd} timed out after 60s.\n")
        return 1

    if proc.stderr:
        sys.stderr.write(proc.stderr)
    sys.stdout.write(proc.stdout)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
