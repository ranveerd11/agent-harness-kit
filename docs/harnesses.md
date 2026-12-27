# Harness Configuration & Protocol Matrix

`agent-harness-kit` normalizes tool-call payloads into a single `ToolCall` contract inside `core/scripts/global-harness-guard.py`.

## Protocol & Config Summary

| Target | Config File | Config Merge Strategy | Guard Hook Mechanism | Model Registry |
|---|---|---|---|---|
| `claude-code` | `~/.claude/settings.json` | Strict JSON parse + deep merge of `hooks.PreToolUse` (guard first) and `permissions.deny` | Native `PreToolUse` (`.*`) shell wrapper (`exit 2` fail-closed) | `~/.claude/harness/models.env` |
| `antigravity` | `~/.gemini/config/hooks.json` | Timestamped backup + atomic copy | Native `PreToolUse` (`*`) shell wrapper (`{"decision":"deny"}` fail-closed) | `~/.gemini/config/harness/models.env` |
| `codex` | `${CODEX_HOME:-~/.codex}/config.toml` | Sentinel-delimited block (`# BEGIN agent-harness-kit` .. `# END agent-harness-kit`), preserves all user TOML | Codex native sandbox + `--check-cmd` + repo `git commit-msg` hook | `~/.codex/harness/models.env` |
| `opencode` | `${XDG_CONFIG_HOME:-~/.config}/opencode/opencode.json` | Strict JSON parse + deep merge of `$schema` and `permission.bash` | Native TS plugin `plugins/global-harness-guard.ts` (`tool.execute.before`, fail-closed) | `~/.config/opencode/harness/models.env` |
| `t3code` *(experimental)* | `${T3CODE_HOME:-~/.t3code}/t3code-harness.json` | Manifest-managed file (read-only toward local CLIs) | Underlying CLI hooks + `t3code-bridge.sh` + repo `AGENTS.md` & `commit-msg` hook | Delegates to underlying CLIs |

## Target-Specific Notes

### Claude Code
- Supports `--install-mcp` (registers pinned `openqodex` and `rea` servers) and `--install-context-mode`.
- Subagents `repo-scout` and `strategic-advisor` are installed under `~/.claude/agents/`.

### Antigravity CLI
- Creates `~/.gemini/config/AGENTS.md` and symlinks `GEMINI.md -> AGENTS.md` (falls back to copy if symlinks are unsupported).
- Supports `--install-mcp` (merges pinned `openqodex` and `rea` entries into `mcp_config.json`).
- Includes headless review bridges (`openqodex-agy-review.py`, and optional `hallmark-agy-review.py` when `~/.agents/skills/hallmark` is installed).

### OpenAI Codex CLI
- Respects `$CODEX_HOME` if set (defaults to `~/.codex`).
- `tier-dispatch.sh` runs scouts and advisors via `codex exec --sandbox read-only --ephemeral`.
- Supports `--install-mcp` via `codex mcp add`.

### OpenCode
- Respects `$XDG_CONFIG_HOME` if set (defaults to `~/.config/opencode`).
- Supports `--install-mcp` (merges pinned `openqodex` and `rea` entries into `opencode.json`).
- `plugins/global-harness-guard.ts` intercepts every `tool.execute.before` event and throws an `Error` if `global-harness-guard.py` denies or fails to execute.
- `tier-dispatch.sh` runs scouts and advisors via `opencode run --model <provider/model>`.

### T3 Code (Experimental)
- T3 Code is a control surface rather than a standalone model harness.
- Run `~/.t3code/scripts/t3code-bridge.sh status` to check which underlying CLIs (`claude`, `codex`, `opencode`) are installed and armed with guards.
- Run `~/.t3code/scripts/t3code-bridge.sh mcp-hint https://<your-t3-host>/mcp` to print the MCP link commands.
