# agent-harness-kit

Portable, defense-in-depth **Asymmetric 4-Tier Engineering Harness** for terminal coding agents. Supports deterministic provisioning for both **Claude Code** (`~/.claude/`) and **Antigravity CLI** (`~/.gemini/config/`) from a single dual-protocol codebase.

## Architecture Overview

| Tier | Responsibility | Claude Code Default (`models.claude.env`) | Antigravity Default (`models.agy.env`) |
|---|---|---|---|
| **Tier 0** | Mechanical safety gates, AST graph, FTS5 sandbox, SHA-256 web-guidance wrapper (0 LLM tokens) | `PreToolUse` (`.*`) fail-closed guard, `openqodex-push-gate.py`, Git `commit-msg`, `context-mode` | `PreToolUse` (`*`) fail-closed guard, `openqodex-push-gate.py`, Git `commit-msg`, `context-mode` |
| **Tier 1A** | Parallel read-only codebase scouts (`<45 line` digests) | `haiku` (`low`) via `repo-scout` / `tier-dispatch.sh scout` | `gemini-4-hydrogen-high` |
| **Tier 1B** | Fresh-context security/AST & visual PNG review bridges | `sonnet` (`high`) via `openqodex` / `hallmark-claude-review.py` | `gemini-4-neon-high` |
| **Tier 2** | Lead TDD builder (Red-Green-Refactor, >=80% coverage) | `sonnet` (`medium`) | `gemini-4-neon-medium` |
| **Tier 3A** | Zero-transcript Strategic Advisor (`plan`, `rabbit-hole`, `diff`, `apply-review`) | `opus` (`high`) | `claude-sonnet-5-5-medium` |
| **Tier 3B** | Deep / long-context / cross-vendor escalation (`--deep`) | `opus` (`max`) or optional `CROSS_VENDOR_ADVISOR_CMD` | `gemini-4-neon-xhigh` |

## Quickstart: Provisioning a Claude Code Machine (~2 Minutes)

```bash
# 1. Prerequisites
brew install python@3.12 node jq gh
npm i -g @anthropic-ai/claude-code context-mode@2.2.11

# 2. Clone and install the harness (backs up existing settings.json automatically)
git clone git@github.com:ranveerd11/agent-harness-kit.git ~/.agent-harness-kit
cd ~/.agent-harness-kit
./install.sh --target claude-code --install-context-mode --install-mcp

# 3. Run the deterministic verification doctor & full test suite
./verify-machine.sh --target claude-code
```

## Bootstrapping a New Project Repository

```bash
# Claude Code repository
~/.claude/templates/setup-project.sh --target claude-code /path/to/repo

# Antigravity repository
~/.gemini/config/templates/setup-project.sh --target antigravity /path/to/repo
```

Pass `--dry-run` first to preview every file and Git `commit-msg` hook that would be created.

## Keeping Multiple Machines in Sync

```bash
cd ~/.agent-harness-kit
git pull --ff-only
./install.sh --target claude-code
./verify-machine.sh --target claude-code
```

## Security & Verification Guarantees

- **Dual-Protocol Fail-Closed Guard (`core/scripts/global-harness-guard.py`)**: Auto-detects both Claude Code (`tool_name`/`tool_input`) and Antigravity (`toolCall`) payloads. Uses a single-pass POSIX shell preprocessor + `shlex` lexer that preserves multi-line quoted strings while blocking `--no-verify`, `core.hooksPath` overrides, force/delete/mirror pushes, `git reset --hard`, `git clean -f`, destructive `rm`, `eval`, mid-word `#` comment bypasses, and forbidden attribution patterns.
- **Role-Based Access Control (RBAC)**: Child `scout` and `advisor` processes run with `HFY_TIER_DEPTH=1` and `HFY_TIER_ROLE=scout|advisor`, mechanically denying every tool outside native read-only allowlists.
- **Pre-Push Receipt Gate (`core/scripts/openqodex-push-gate.py`)**: Intercepts `git push` across shell wrappers, continuations, and subshells, denies agent-spoofed `OPENQODEX_SKIP=1`, and requires an OpenQodex verification receipt before pushing.
- **Zero-Drift Test Suite (`core/scripts/tests/`)**: Runs via `pytest` against both protocol schemas, strict PyYAML frontmatter validation across all skills/agents/rules, and isolated temp-`HOME` installer smoke tests.
