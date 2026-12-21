# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- Multi-harness support for **OpenAI Codex CLI** (`targets/codex/`), **OpenCode** (`targets/opencode/` with native TypeScript `tool.execute.before` fail-closed plugin), and **T3 Code** (`targets/t3code/`, experimental control-plane bridge).
- Normalized `ToolCall` multi-protocol adapter in `core/scripts/global-harness-guard.py` supporting Claude Code, Antigravity, OpenCode, `--check-cmd`, and `--commit-msg`.
- Secret-file protection (`.env*`, `.ssh`, `.aws`, `.gnupg`, private keys) and harness self-protection across all 5 harness roots.
- Manifest-tracked idempotent installer (`install.sh`) with `--target auto|all|<csv>`, `--uninstall`, stale file cleanup, atomic JSON/TOML config merging, and zero-churn re-runs.
- Universal project bootstrapper (`setup-project.sh --target universal`) creating portable `AGENTS.md` + symlinks + worktree-aware Git `commit-msg` hook.
- Open-source governance files (`LICENSE`, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`), `pyproject.toml`, `Makefile`, `docs/`, and cross-platform GitHub Actions CI (`ubuntu-latest` + `macos-latest`).

### Changed
- Scrubbed all personal contributor metadata, hardcoded local paths, affiliate links, and Unicode em-dashes.
- Updated `core/harness/models.agy.env` and `core/harness/forbidden_attribution_patterns.txt` to latest defaults.
