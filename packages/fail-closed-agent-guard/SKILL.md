---
name: fail-closed-agent-guard
license: Apache-2.0
description: >-
  Install and configure a deterministic, fail-closed PreToolUse security gate,
  Git commit-msg attribution guard, and 4-tier read-only subagent RBAC harness
  for Claude Code, Antigravity CLI, and other POSIX coding agents. Blocks force
  pushes, --no-verify bypasses, destructive git/rm commands, mid-word comment
  injections, and read-only role escapes while supporting multi-line quoted shell commands.
---

# Fail-Closed Agent Security Guard & 4-Tier Harness

A deterministic, zero-token **Tier-0 mechanical safety layer** for AI coding agents. Instead of relying on system prompts that degrade over long sessions, this skill installs a dual-protocol `PreToolUse` + Git `commit-msg` enforcement gate with a single-pass POSIX shell preprocessor, role-based access control (`RBAC`) for read-only subagents, and an automated verification suite.

## What This Skill Protects Against

1. **Git & History Destruction**: Blocks `git push --force` / `-f` / `+refspec` / `:refspec` / `--delete` / `--mirror`, `git reset --hard`, `git clean -f`, `git commit --no-verify` / `-n`, and `git -c core.hooksPath=...`.
2. **Shell Parser Bypasses**: Uses a stateful POSIX preprocessor + single-pass `shlex` lexer (not fragile regexes) that:
   - Allows legitimate multi-line quoted commands (`git commit -m "title\n\nbody"`, `python3 -c '\n...'`).
   - Blocks unquoted newline chaining (`\n`, `;\n`, `&&\n`), CRLF (`\r\n`), POSIX `\\\n` continuations, mid-word `#` comment tricks (`x=a#b; rm -rf /`), nested `sh/bash/zsh -c`, `eval`, and wrapper prefixes (`sudo`, `env`, `timeout`, `nice`, `nohup`, `exec`).
   - Fails closed on unclosed quotes, malformed JSON, or missing guard scripts.
3. **Read-Only Subagent Isolation (RBAC)**: When `HFY_TIER_ROLE` is set to `scout` or `advisor`, mechanically denies every tool outside native read-only allowlists (`Read`, `Grep`, `Glob`, `LS`, `WebSearch` / `read_file`, `grep_search`, `find_by_name`, `list_dir`, `search_web`), preventing read-only reviewers from invoking `Bash`, `Write`, `Edit`, `Agent`, `run_workflow`, or MCP write tools.
4. **Clean Commit & PR Hygiene**: Scans `git commit` (`-m`, `-F`, `--file`) and `gh pr/issue` (`--title`, `--body`, `--body-file`) plus `.git/hooks/commit-msg` against a configurable pattern file, failing closed if patterns are missing.
5. **Harness Self-Protection**: Setting `HFY_PROTECT_HARNESS=1` blocks write/edit tools from modifying the guard script or hook configuration files themselves.

## Installation Workflow

### Step 1: Copy Core Guard & Pattern File

For **Claude Code**:
```bash
mkdir -p ~/.claude/scripts ~/.claude/harness
cp scripts/global-harness-guard.py ~/.claude/scripts/global-harness-guard.py
cp references/forbidden_attribution_patterns.txt ~/.claude/harness/forbidden_attribution_patterns.txt
chmod +x ~/.claude/scripts/global-harness-guard.py
```

For **Antigravity CLI**:
```bash
mkdir -p ~/.gemini/config/scripts ~/.gemini/config/harness
cp scripts/global-harness-guard.py ~/.gemini/config/scripts/global-harness-guard.py
cp references/forbidden_attribution_patterns.txt ~/.gemini/config/harness/forbidden_attribution_patterns.txt
chmod +x ~/.gemini/config/scripts/global-harness-guard.py
```

### Step 2: Register the Fail-Closed `PreToolUse` Hook

- **Claude Code (`~/.claude/settings.json`)**: Merge the `PreToolUse` block from `references/claude-settings.json` (uses JS regex `"matcher": ".*"` and `exit 2` fail-closed shell envelope). Never overwrite existing hooks; prepend the guard entry so it runs first.
- **Antigravity CLI (`~/.gemini/config/hooks.json`)**: Merge the `global-harness-guard` block from `references/antigravity-hooks.json` (uses `"matcher": "*"` and emits explicit `{"decision":"deny",...}` on script crash or missing file).

### Step 3: Optional - Install Repo-Local Git `commit-msg` Hook & 4-Tier Dispatcher

- Copy `scripts/tier-dispatch-claude.sh` (or `scripts/tier-dispatch-agy.sh`) and `references/models.claude.env` to enable zero-transcript headless `scout` and `advisor` checkpoints (`plan`, `rabbit-hole`, `diff`) with `HFY_TIER_DEPTH` recursion protection.
- Run `scripts/setup-project.sh --target claude-code --dry-run <repo-path>` to preview installing a worktree-aware `.git/hooks/commit-msg` hook and workspace operating contract.

### Step 4: Verify Installation (Deterministic Proof)

Run the bundled verification suite to prove the guard is active and failing closed:
```bash
python3 scripts/verify-guard.py --guard ~/.claude/scripts/global-harness-guard.py --protocol claude
```
Expected output: `ALL GUARD CHECKS PASSED (exit 0)`.

## Reference Files Included

- `scripts/global-harness-guard.py`: Multi-protocol fail-closed security gate (supports Claude Code, Antigravity CLI, OpenCode, Codex, Grok Build, GitHub Copilot, and Git `--commit-msg`).
- `scripts/verify-guard.py`: Zero-dependency stdlib self-test suite (verifies benign multiline commands, bypasses, RBAC isolation, self-protection, and fail-closed JSON handling).
- `scripts/tier-dispatch-claude.sh`: Read-only headless checkpoint dispatcher (`scout`, `advisor --checkpoint plan|rabbit-hole|diff`).
- `scripts/setup-project.sh`: Idempotent, worktree-aware repo bootstrapper (`--dry-run` supported).
- `references/claude-settings.json`: Fail-closed `PreToolUse` (`.*`) + fail-open `PostToolUse` secret scrubber hook snippet + `permissions.deny` baseline.
- `references/antigravity-hooks.json`: Fail-closed `PreToolUse` (`*`) + fail-open `PostToolUse` secret scrubber hook snippet.
- `references/forbidden_attribution_patterns.txt`: Configurable regex list for clean commit/PR hygiene.
- `references/models.claude.env`: Asymmetric 4-tier model + effort configuration template.
- `references/threat-model.md`: Documented security boundaries, parser guarantees, and defense-in-depth notes.
