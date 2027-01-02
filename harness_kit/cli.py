"""Thin zero-dependency stdlib CLI entrypoint for ShearPin (compat alias: harness-kit).

Supports:
  shearpin install [--target ...] [--dry-run] [--install-mcp] [--install-context-mode] [--with-sandbox] [--with-workflow-skills]
  shearpin uninstall [--target ...] [--dry-run]
  shearpin verify [--target ...] [--skip-live] [--skip-tests] [--with-sandbox]
  shearpin doctor [--target ...]
  shearpin init-repo [--target ...] [--dry-run] [project_path]
  shearpin audit [--since 7d] [--verify-chain] [--format table|json|csv|sarif]
  shearpin scan [path] [--format text|json|sarif] [--fail-on critical|high|medium]
  shearpin sandbox [profile|probe|run ...]
  shearpin allow-once <code> [--ttl 60s]
  shearpin snapshot|undo|snapshots ...
  shearpin sync --from <url> --ref <sha>
  shearpin --version
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path
from typing import Optional

from harness_kit import __version__


def _is_valid_bundle(candidate: Path) -> bool:
    return (
        candidate.is_dir()
        and (candidate / "install.sh").is_file()
        and (candidate / "versions.lock").is_file()
        and (candidate / "core").is_dir()
        and (candidate / "targets").is_dir()
    )


def resolve_bundle_root() -> Optional[Path]:
    """Resolve the trusted bundle root in strict order (never consulting CWD):
    1. Explicit SHEARPIN_BUNDLE_ROOT override (takes precedence; fails closed if invalid).
    2. Legacy HARNESS_KIT_BUNDLE_ROOT override (fails closed if invalid).
    3. Packaged wheel bundle at harness_kit/_bundle/.
    4. Source checkout parent directory (only when pyproject.toml names shearpin or agent-harness-kit).
    """
    shearpin_override = os.environ.get("SHEARPIN_BUNDLE_ROOT", "").strip()
    if shearpin_override:
        cand = Path(shearpin_override).expanduser().resolve(strict=False)
        return cand if _is_valid_bundle(cand) else None

    env_override = os.environ.get("HARNESS_KIT_BUNDLE_ROOT", "").strip()
    if env_override:
        cand = Path(env_override).expanduser().resolve(strict=False)
        return cand if _is_valid_bundle(cand) else None

    pkg_dir = Path(__file__).resolve().parent
    bundled = pkg_dir / "_bundle"
    if _is_valid_bundle(bundled):
        return bundled

    checkout = pkg_dir.parent
    pyproject = checkout / "pyproject.toml"
    if pyproject.is_file() and _is_valid_bundle(checkout):
        try:
            txt = pyproject.read_text(encoding="utf-8")
            if 'name = "shearpin"' in txt or 'name = "agent-harness-kit"' in txt:
                return checkout
        except OSError:
            pass
    return None


def _run_bash_script(script_path: Path, args: list[str]) -> int:
    if not script_path.is_file():
        sys.stderr.write(f"Error: Required script missing in bundle: {script_path}\n")
        return 2
    proc = subprocess.run(["bash", str(script_path), *args], check=False)
    return proc.returncode


def _run_python_script(script_path: Path, args: list[str]) -> int:
    if not script_path.is_file():
        sys.stderr.write(f"Error: Required script missing in bundle: {script_path}\n")
        return 2
    proc = subprocess.run([sys.executable, str(script_path), *args], check=False)
    return proc.returncode


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shearpin",
        description="ShearPin: provision and verify fail-closed safety guardrails across AI coding harnesses.",
    )
    parser.add_argument("--version", action="version", version=f"shearpin {__version__}")
    sub = parser.add_subparsers(dest="subcommand")

    p_inst = sub.add_parser("install", help="Install or update harness guardrails for target(s).")
    p_inst.add_argument("--target", default="auto", help="Target name(s), comma-separated, all, or auto.")
    p_inst.add_argument("--dry-run", action="store_true", help="Preview changes without writing files.")
    p_inst.add_argument("--install-mcp", action="store_true", help="Register pinned MCP servers.")
    p_inst.add_argument("--install-context-mode", action="store_true", help="Run context-mode setup where supported.")
    p_inst.add_argument("--with-sandbox", action="store_true", help="Generate declarative OS sandbox profile and verify backend.")
    p_inst.add_argument("--with-workflow-skills", action="store_true", help="Also install optional role/persona workflow skills.")

    p_uninst = sub.add_parser("uninstall", help="Remove manifest-managed harness files and hooks.")
    p_uninst.add_argument("--target", default="auto", help="Target name(s), comma-separated, all, or auto.")
    p_uninst.add_argument("--dry-run", action="store_true", help="Preview removals without modifying files.")

    p_ver = sub.add_parser("verify", help="Run machine verification and fail-closed probes.")
    p_ver.add_argument("--target", default="auto", help="Target name(s), comma-separated, all, or auto.")
    p_ver.add_argument("--skip-live", action="store_true", help="Skip live model/bridge validation.")
    p_ver.add_argument("--skip-tests", action="store_true", help="Skip pytest suite.")
    p_ver.add_argument("--with-sandbox", action="store_true", help="Run live OS sandbox escape probe.")

    p_doc = sub.add_parser("doctor", help="Fast health check of installed targets and guardrails.")
    p_doc.add_argument("--target", default="auto", help="Target name(s), comma-separated, all, or auto.")

    p_init = sub.add_parser("init-repo", help="Bootstrap AGENTS.md and git commit-msg guard in a repository.")
    p_init.add_argument("--target", default="universal", help="Target profile for project bootstrap.")
    p_init.add_argument("--dry-run", action="store_true", help="Preview repo setup without modifying files.")
    p_init.add_argument("project_path", nargs="?", default=".", help="Path to target repository (default: '.').")

    p_aud = sub.add_parser("audit", help="Inspect and verify SHA-256 hash-chained local audit receipts.")
    p_aud.add_argument("--file", default=None, help="Path to audit.jsonl override.")
    p_aud.add_argument("--since", default=None, help="Filter window (e.g. 7d, 24h, 2w, or ISO date).")
    p_aud.add_argument("--verify-chain", action="store_true", help="Verify cryptographic hash chain integrity.")
    p_aud.add_argument("--format", choices=("table", "json", "csv", "sarif"), default="table", help="Output format.")
    p_aud.add_argument("--decision", default=None, help="Filter by decision (allow, deny, ask, scrub).")
    p_aud.add_argument("--rule", default=None, help="Filter by rule_id prefix.")
    p_aud.add_argument("--limit", type=int, default=None, help="Limit to most recent N matching entries.")

    p_scan = sub.add_parser("scan", help="Scan an untrusted repository for rogue hooks, shadow MCPs, and prompt injection.")
    p_scan.add_argument("target_path", nargs="?", default=".", help="Path to repository to scan (default: '.').")
    p_scan.add_argument("--format", choices=("text", "json", "sarif"), default="text", help="Output format.")
    p_scan.add_argument("--fail-on", choices=("critical", "high", "medium"), default="medium", help="Minimum severity to fail on.")

    p_sb = sub.add_parser("sandbox", help="Run commands, inspect profiles, or probe OS-level sandboxing.")
    p_sb.add_argument("sandbox_args", nargs=argparse.REMAINDER, help="Arguments forwarded to harness_sandbox.py.")

    p_ao = sub.add_parser("allow-once", help="Mint a single-use time-boxed break-glass approval token (human TTY only).")
    p_ao.add_argument("code", help="6-character challenge code from a blocked command.")
    p_ao.add_argument("--ttl", default="60s", help="Approval token TTL (10s..300s, default: 60s).")

    p_snap = sub.add_parser("snapshot", help="Capture a lightweight working-tree checkpoint.")
    p_snap.add_argument("--label", default="manual", help="Optional snapshot label.")
    p_snap.add_argument("--repo", default=".", help="Repository path (default: '.').")

    p_undo = sub.add_parser("undo", help="Restore workspace to a prior snapshot (human TTY only).")
    p_undo.add_argument("snapshot_id", nargs="?", default="last", help="Snapshot ID or 'last'.")
    p_undo.add_argument("--dry-run", action="store_true", help="Preview restore without modifying files.")
    p_undo.add_argument("--repo", default=".", help="Repository path (default: '.').")

    p_snaps = sub.add_parser("snapshots", help="List or prune working-tree snapshots.")
    p_snaps.add_argument("subaction", choices=("list", "prune"), help="Action: list or prune.")
    p_snaps.add_argument("--repo", default=".", help="Repository path (default: '.').")
    p_snaps.add_argument("--max-count", type=int, default=20)
    p_snaps.add_argument("--max-age-days", type=int, default=7)
    p_snaps.add_argument("--format", choices=("table", "json"), default="table")

    p_sync = sub.add_parser("sync", help="Pull and monotonically merge a pinned team policy bundle.")
    p_sync.add_argument("--from", dest="from_url", required=True, help="Git repository URL (https:// or ssh://).")
    p_sync.add_argument("--ref", required=True, help="Pinned 40-char commit SHA (or tag with --allow-tag).")
    p_sync.add_argument("--allow-tag", action="store_true", help="Resolve a Git tag to its commit SHA.")
    p_sync.add_argument("--dry-run", action="store_true", help="Validate and preview merge without writing files.")

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = _build_parser()
    ns = parser.parse_args(argv)
    if not ns.subcommand:
        parser.print_help()
        return 0

    root = resolve_bundle_root()
    if root is None:
        sys.stderr.write("Error: Could not locate a valid shearpin bundle root; failing closed.\n")
        return 2

    if ns.subcommand == "install":
        args = ["--target", ns.target]
        if ns.dry_run:
            args.append("--dry-run")
        if ns.install_mcp:
            args.append("--install-mcp")
        if ns.install_context_mode:
            args.append("--install-context-mode")
        if ns.with_sandbox:
            args.append("--with-sandbox")
        if ns.with_workflow_skills:
            args.append("--with-workflow-skills")
        return _run_bash_script(root / "install.sh", args)

    if ns.subcommand == "uninstall":
        args = ["--target", ns.target, "--uninstall"]
        if ns.dry_run:
            args.append("--dry-run")
        return _run_bash_script(root / "install.sh", args)

    if ns.subcommand == "verify":
        args = ["--target", ns.target]
        if ns.skip_live:
            args.append("--skip-live")
        if ns.skip_tests:
            args.append("--skip-tests")
        if ns.with_sandbox:
            args.append("--with-sandbox")
        return _run_bash_script(root / "verify-machine.sh", args)

    if ns.subcommand == "doctor":
        return _run_bash_script(root / "verify-machine.sh", ["--target", ns.target, "--skip-tests", "--skip-live"])

    if ns.subcommand == "init-repo":
        args = ["--target", ns.target]
        if ns.dry_run:
            args.append("--dry-run")
        args.append(ns.project_path)
        return _run_bash_script(root / "core" / "templates" / "setup-project.sh", args)

    if ns.subcommand == "audit":
        args: list[str] = ["--format", ns.format]
        if ns.file:
            args.extend(["--file", ns.file])
        if ns.since:
            args.extend(["--since", ns.since])
        if ns.verify_chain:
            args.append("--verify-chain")
        if ns.decision:
            args.extend(["--decision", ns.decision])
        if ns.rule:
            args.extend(["--rule", ns.rule])
        if ns.limit is not None:
            args.extend(["--limit", str(ns.limit)])
        return _run_python_script(root / "core" / "scripts" / "harness_audit.py", args)

    if ns.subcommand == "scan":
        args = [ns.target_path, "--format", ns.format, "--fail-on", ns.fail_on]
        return _run_python_script(root / "core" / "scripts" / "harness_scan.py", args)

    if ns.subcommand == "sandbox":
        return _run_python_script(root / "core" / "scripts" / "harness_sandbox.py", list(ns.sandbox_args))

    if ns.subcommand == "allow-once":
        return _run_python_script(root / "core" / "scripts" / "harness_allow_once.py", [ns.code, "--ttl", ns.ttl])

    if ns.subcommand == "snapshot":
        return _run_python_script(root / "core" / "scripts" / "harness_undo.py", ["snapshot", "--label", ns.label, "--repo", ns.repo])

    if ns.subcommand == "undo":
        args = ["undo", ns.snapshot_id, "--repo", ns.repo]
        if ns.dry_run:
            args.append("--dry-run")
        return _run_python_script(root / "core" / "scripts" / "harness_undo.py", args)

    if ns.subcommand == "snapshots":
        return _run_python_script(
            root / "core" / "scripts" / "harness_undo.py",
            [
                "snapshots",
                ns.subaction,
                "--repo",
                ns.repo,
                "--max-count",
                str(ns.max_count),
                "--max-age-days",
                str(ns.max_age_days),
                "--format",
                ns.format,
            ],
        )

    if ns.subcommand == "sync":
        args = ["--from", ns.from_url, "--ref", ns.ref]
        if ns.allow_tag:
            args.append("--allow-tag")
        if ns.dry_run:
            args.append("--dry-run")
        return _run_python_script(root / "core" / "scripts" / "harness_sync.py", args)

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
