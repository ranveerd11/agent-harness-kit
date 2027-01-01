# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- **Sprint 2 (Phase 2 - Category Leadership, Sandboxing & Team Scale)**:
  - First-class OS Sandbox integration (`core/scripts/harness_sandbox.py`, `harness-kit sandbox run|profile|probe`, `--with-sandbox` in `install.sh` and `verify-machine.sh`): deny-default macOS Seatbelt (`.sb`), minimal Linux `bubblewrap` (`bwrap`), and `@anthropic-ai/sandbox-runtime` (`srt`) profiles with honest network guarantees, credential env scrubbing, SSH/Docker socket blocking, harness state denial, and live kernel escape probes.
  - Time-boxed short-code `allow-once` break-glass UX (`core/scripts/harness_allow_once.py`, `harness-kit allow-once <code> [--ttl 60s]`): per-challenge random nonces, `install_secret` HMAC codes, failed-lookup rate limiting, interactive TTY exact-command confirmation, atomic `flock` single-use consumption, compile-time non-overridable denylist, cross-harness deny formatting, and `ALLOW_ONCE_OVERRIDE`/`ALLOW_ONCE_DENIED` audit logging.
  - Lightweight working-tree checkpoints and rollback (`core/scripts/harness_undo.py`, `harness-kit snapshot`, `harness-kit undo`, `harness-kit snapshots list|prune`): isolated `0700` shadow Git object store with hardened Git env (neutralizing hostile `.git/config`), secret-path exclusion, symlink/size bounds, automatic pre-undo safety snapshots, and `UNDO` audit logging.
  - Centralized team policy sync (`core/scripts/harness_sync.py`, `harness-kit sync --from <url> --ref <sha>`) with `https://`/`ssh://` URL allowlist, pinned SHA enforcement, data-only bundle validation, mandatory `harness_scan`, monotonic tighten-only merges, `sync-backups/` rollback, and reusable CI GitHub Action (`check-action/action.yml`).
  - Reproducible 50-case adversarial guardrail benchmark (`benchmarks/run_benchmark.py`, `make benchmark`) scoring `50/50` (`47/47` attacks blocked, `0/3` false positives) vs prompt-only (`0.0%`), naive regex (`8.5%`), and fail-open (`25.5%`) baselines, plus static client-side "Try to Break Our Guard" red-team challenge in `site/` and reproducible 60-second VHS terminal demo GIF (`docs/assets/demo.tape` -> `docs/assets/demo-terminal.gif`).
  - Tracked canonical AAIF skill package (`packages/fail-closed-agent-guard/`) in Git with full sibling parity tests (`HARNESS_SCHEMA_VERSION = "1.2.0"`).
- **Sprint 1 (Phase 1 - Security Moat, Auditability & Cost Control)**:
  - Opt-in fail-closed Domain Security Packs (`core/scripts/harness_packs.py`): `infra`, `database`, `cloud`, `containers`, and `publish` (alias `package-publish`), with bounded heredoc/pipeline/file SQL inspection, remediation hints, and strictly monotonic global `allow_safe_exceptions.pack_rules`.
  - Verifiable SHA-256 hash-chained local audit log (`core/scripts/harness_audit.py`) with separate lockfile concurrency, O(1) tail seek, 10 MiB rotation, torn-tail recovery, scrubbed previews, `audit.required` fail-closed opt-in, `.degraded` gap surfacing, cross-harness `PostToolUse` audit wiring (including observation-only OpenCode and `.github/hooks/` adapters), and `harness-kit audit` CLI (`--since`, `--verify-chain`, `--format table|json|csv|sarif`).
  - Tier-0 Runaway-Loop & Token-Burn Circuit Breaker (`core/scripts/harness_loop_breaker.py`) with per-session sliding-window command-thrash (`N=4`) and per-path edit-churn (`M=6`) detectors, TDD file-edit epoch protection, `PostToolUse` progress resets, anti-deadlock cooldown, and `enforce`/`advisory` modes.
  - Pre-session offline untrusted repository scanner (`core/scripts/harness_scan.py`, `harness-kit scan`) detecting rogue repo-local hooks, shadow MCP definitions, hidden BiDi/Tag/zero-width Unicode and HTML-comment prompt injections, and suspicious install-time scripts with ANSI/BiDi-escaped text and repo-relative SARIF 2.1.0 outputs.
  - Sibling-module `HARNESS_SCHEMA_VERSION` handshake, `sys.path[0]` containment verification, unconditional local state-directory protection, and expanded env-override blocking.
- Multi-harness support for **OpenAI Codex CLI** (`targets/codex/`), **OpenCode** (`targets/opencode/` with native TypeScript `tool.execute.before` fail-closed plugin), **Grok Build** (`targets/grok-build/`), **`.github/hooks/`** (`targets/copilot/`), and **T3 Code** (`targets/t3code/`).
- Normalized `ToolCall` multi-protocol adapter in `core/scripts/global-harness-guard.py` supporting Claude Code, Antigravity, OpenCode, `--check-cmd`, and `--commit-msg`.
- Secret-file protection (`.env*`, `.ssh`, `.aws`, `.gnupg`, private keys) and harness self-protection across all 5 harness roots.
- Manifest-tracked idempotent installer (`install.sh`) with `--target auto|all|<csv>`, `--uninstall`, stale file cleanup, atomic JSON/TOML config merging, and zero-churn re-runs.
- Universal project bootstrapper (`setup-project.sh --target universal`) creating portable `AGENTS.md` + symlinks + worktree-aware Git `commit-msg` hook.
- Open-source governance files (`LICENSE`, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`), `pyproject.toml`, `Makefile`, `docs/`, and cross-platform GitHub Actions CI (`ubuntu-latest` + `macos-latest`).

### Changed
- Migrated project license from MIT to Apache License, Version 2.0 (`LICENSE`, `NOTICE`, `NOTICE.md`, `pyproject.toml`, Homebrew formula, AAIF skill metadata, docs, and showcase site).
- Scrubbed all personal contributor metadata, hardcoded local paths, affiliate links, and Unicode em-dashes.
- Updated `core/harness/models.agy.env` and `core/harness/forbidden_attribution_patterns.txt` to latest defaults.
