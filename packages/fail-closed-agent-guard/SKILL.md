---
name: fail-closed-agent-guard
license: Apache-2.0
description: >-
  Install and configure ShearPin (shearpin), a deterministic fail-closed Tier-0
  PreToolUse runtime firewall, OS sandbox orchestrator, PostToolUse secret
  scrubber, Domain Security Packs, SHA-256 hash-chained audit trail, runaway-loop
  circuit breaker, offline repo scanner, allow-once break-glass, working-tree
  undo, and team policy sync across 7 AI coding agent harnesses.
---

# ShearPin: Fail-Closed Agent Runtime Firewall & 4-Tier Harness

A deterministic, zero-token **Tier-0 mechanical safety layer** (`shearpin`, compat alias `harness-kit`) for AI coding agents across **Claude Code**, **Antigravity CLI**, **OpenAI Codex CLI**, **OpenCode**, **Grok Build** (`cursor`), **GitHub Copilot**, and **T3 Code**.

## Quick Install Channels

- **Zero-clone Python**: `uvx shearpin install --target auto` (or `pipx install shearpin`)
- **Homebrew**: `brew install ranveerd11/tap/shearpin`
- **Node (`npx`, pinned SHA-256)**: `npx shearpin install --target auto`
- **Claude Code Native Plugin**: `/plugin marketplace add ranveerd11/shearpin` then `/plugin install shearpin@shearpin` (note: use either the Claude Code plugin OR `shearpin install --target claude-code`, not both simultaneously, to avoid duplicate hook execution and single-use `allow-once` token conflicts).

## What ShearPin Protects Against

1. **Git, Filesystem & Pipe-to-Shell Destruction**: Blocks `git push --force` / `-f` / `+refspec` / `:refspec` / `--delete` / `--mirror`, `git reset --hard`, `git clean -f`, `git commit --no-verify`, `rm -rf /` or `$HOME`, `curl ... | sh`, `base64 -d | sh`, `bash <(curl ...)`, and parser-evasion tricks.
2. **Stateful POSIX Shell Lexer**: Allows legitimate multi-line quoted commands (`git commit -m "title\n\nbody"`) while blocking unquoted newline chaining, CRLF/line-continuation smuggling, mid-word `#` comment tricks, wrapper prefixes (`sudo`, `env`, `timeout`, `nice`, `nohup`, `exec`), `eval`, and recursive `sh/bash/zsh -c` payloads (depth 3). Fails closed on unclosed quotes, malformed JSON, or missing guard scripts.
3. **Domain Security Packs (`harness_packs.py`)**: 5 opt-in fail-closed declarative packs (`infra`, `database`, `cloud`, `containers`, `publish`) with bounded heredoc/pipeline/`-f` SQL inspection, remediation hints, and global-only monotonic `allow_safe_exceptions.pack_rules`.
4. **Tamper-Evident Audit Receipts (`shearpin audit`)**: Append-only `0600` SHA-256 hash-chained JSONL log (`audit.jsonl`) with secret-scrubbed previews, `--verify-chain`, and `table`/`json`/`csv`/`sarif` exports.
5. **Runaway-Loop Circuit Breaker (`harness_loop_breaker.py`)**: Per-session sliding-window command-thrash (`N=4`) and edit-churn (`M=6`) breaker halting stuck loops at 0 tokens while protecting legitimate TDD edit-test cycles.
6. **Offline Pre-Session Repo Scanner (`shearpin scan`)**: Detects rogue repo-local hooks, shadow MCP servers, hidden BiDi/Tag Unicode or HTML-comment prompt injections, and suspicious install scripts (`--format text|json|sarif`).
7. **OS-Level Sandbox (`shearpin sandbox` / `--with-sandbox`)**: Deny-default macOS `sandbox-exec`, minimal Linux `bubblewrap` (`bwrap`), and `@anthropic-ai/sandbox-runtime` (`srt`) profiles with credential env scrubbing, SSH/Docker socket isolation, and live kernel escape probes.
8. **Break-Glass `allow-once`, Working-Tree `undo` & Team `sync`**: Nonce-HMAC 6-char interactive TTY `shearpin allow-once <code>`, isolated `0700` shadow-Git `shearpin snapshot` / `shearpin undo` rollback, and pinned-SHA `shearpin sync --from <url> --ref <sha>`.
9. **Read-Only Subagent RBAC & Harness Self-Protection**: Child scouts/advisors (`HFY_TIER_ROLE=scout|advisor`, `HFY_TIER_DEPTH=1`) are mechanically limited to read-only allowlists. Harness self-protection is **enabled by default** (unless `HFY_ALLOW_HARNESS_EDIT=1`), while policy files, local audit/session/approval state, and human-only CLIs (`shearpin`/`harness-kit`/`uvx`/`npx`/`pipx` `allow-once`/`undo`/`sync`) are unconditionally protected.

## Manual Installation Workflow (From This Skill Bundle)

### Step 1: Copy Core Guard, Sibling Modules & Pattern File

For **Claude Code**:
```bash
mkdir -p ~/.claude/scripts ~/.claude/harness
cp scripts/global-harness-guard.py scripts/harness_*.py scripts/openqodex-push-gate.py scripts/post-tool-secret-scrubber.py ~/.claude/scripts/
cp references/forbidden_attribution_patterns.txt ~/.claude/harness/forbidden_attribution_patterns.txt
chmod +x ~/.claude/scripts/global-harness-guard.py ~/.claude/scripts/openqodex-push-gate.py ~/.claude/scripts/post-tool-secret-scrubber.py
```

For **Antigravity CLI**:
```bash
mkdir -p ~/.gemini/config/scripts ~/.gemini/config/harness
cp scripts/global-harness-guard.py scripts/harness_*.py scripts/openqodex-push-gate.py scripts/post-tool-secret-scrubber.py ~/.gemini/config/scripts/
cp references/forbidden_attribution_patterns.txt ~/.gemini/config/harness/forbidden_attribution_patterns.txt
chmod +x ~/.gemini/config/scripts/global-harness-guard.py ~/.gemini/config/scripts/openqodex-push-gate.py ~/.gemini/config/scripts/post-tool-secret-scrubber.py
```

### Step 2: Register the Fail-Closed `PreToolUse` & `PostToolUse` Hooks

- **Claude Code (`~/.claude/settings.json`)**: Merge `references/claude-settings.json` (`PreToolUse` `.*` fail-closed `exit 2` guard + `openqodex-push-gate.py` + `PostToolUse` secret scrubber). Prepend the guard entry so it runs first.
- **Antigravity CLI (`~/.gemini/config/hooks.json`)**: Merge `references/antigravity-hooks.json` (`PreToolUse` `*` fail-closed deny JSON + `PostToolUse` `overwriteResult` scrubber).

### Step 3: Bootstrap Any Repository & Verify

```bash
# Preview repo bootstrap (supports universal, claude-code, antigravity, codex, opencode, t3code, grok-build, copilot):
scripts/setup-project.sh --target universal --dry-run /path/to/repo

# Run deterministic self-test suite:
python3 scripts/verify-guard.py --guard ~/.claude/scripts/global-harness-guard.py --protocol claude
```
Expected output: `ALL GUARD CHECKS PASSED (exit 0)`.

## Reference Files Included

- `scripts/global-harness-guard.py`: Multi-protocol fail-closed Tier-0 security gate (all 7 harnesses + `--check-cmd` + `--commit-msg`).
- `scripts/harness_packs.py`: Opt-in Domain Security Packs (`infra`, `database`, `cloud`, `containers`, `publish`).
- `scripts/harness_audit.py`: SHA-256 hash-chained local audit log and `audit` CLI.
- `scripts/harness_loop_breaker.py`: Tier-0 runaway-loop and edit-churn circuit breaker.
- `scripts/harness_scan.py`: Offline untrusted-repository and supply-chain scanner (`scan`).
- `scripts/harness_sandbox.py`: OS-level sandbox profiles and kernel escape probes (`sandbox`).
- `scripts/harness_allow_once.py`: Interactive TTY nonce-HMAC single-use break-glass approvals (`allow-once`).
- `scripts/harness_undo.py`: Isolated `0700` shadow-Git working-tree snapshots and rollback (`snapshot`/`undo`/`snapshots`).
- `scripts/harness_sync.py`: Pinned-SHA monotonic team policy sync (`sync`).
- `scripts/openqodex-push-gate.py`: Pre-push OpenQodex code-review receipt gate.
- `scripts/post-tool-secret-scrubber.py`: Fail-open `PostToolUse` secret redaction scrubber.
- `scripts/verify-guard.py`: Zero-dependency stdlib self-test suite.
- `scripts/tier-dispatch-claude.sh`: Read-only headless checkpoint dispatcher (`scout`, `advisor --checkpoint plan|rabbit-hole|diff`).
- `scripts/setup-project.sh`: Idempotent, worktree-aware repo bootstrapper (`--dry-run` supported).
- `references/claude-settings.json`, `references/antigravity-hooks.json`, `references/forbidden_attribution_patterns.txt`, `references/models.claude.env`, `references/threat-model.md`.
