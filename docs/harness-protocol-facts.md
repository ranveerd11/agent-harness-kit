# Verified Target Harness Protocol Matrix (as of December 28, 2026)

Authoritative protocol reference for all 7 target harnesses in `agent-harness-kit`, verified against live documentation and runtime behavior before Phase 0 implementation.

> **Excluded target**: Legacy Gemini CLI is intentionally omitted (superseded by Antigravity CLI).

---

## Master Protocol Matrix

| Harness | Config Paths | Hook Event Names | Pre-Tool Block Mechanism | Default Failure Mode | Post-Tool Output Redaction? | Special Trust / Runtime Rules |
|---|---|---|---|---|---|---|
| **Claude Code** (`claude-code`) | `~/.claude/settings.json`, `.claude/settings.json` | `PreToolUse`, `PostToolUse` (`.*` matcher) | `exit 2` + reason on `stderr` | Fail-open unless wrapper enforces `exit 2` | **Yes** (`updatedToolOutput` / legacy `updatedMCPToolOutput` on `stdout`) | Prepend guard hook first in `PreToolUse` array; pair with `permissions.deny`. |
| **Antigravity CLI** (`antigravity`) | `~/.gemini/config/hooks.json` | `PreToolUse`, `PostToolUse` (`*` matcher) | `{"decision":"deny","reason":...}` on `stdout` | Fail-open unless wrapper emits explicit deny JSON | **Yes** (`{"overwriteResult": "<redacted>"}` on `stdout`) | Supports `run_command\|call_mcp_tool\|mcp_.*` matcher on `PostToolUse`. |
| **OpenAI Codex CLI** (`codex`) | `${CODEX_HOME:-~/.codex}/hooks.json`, `.codex/hooks.json`, `/etc/codex/hooks.json`, or `[hooks]` in `config.toml` | `PreToolUse`, `PostToolUse` (~12 lifecycle events) | `exit 2` + reason on `stderr` (`exit 1` does NOT block) | Fail-open unless wrapper enforces `exit 2` | Needs local runtime verification; rely on `PreToolUse` + OS sandbox first | **Hash-based hook trust**: local/project hooks will NOT run until approved via `/hooks` in TUI (or `--dangerously-bypass-hook-trust` in automation). |
| **OpenCode** (`opencode`) | `${XDG_CONFIG_HOME:-~/.config}/opencode/opencode.json`, `plugins/*.ts` | `tool.execute.before`, `tool.execute.after` | Throw `Error` inside TS plugin (`tool.execute.before`) | Fail-closed when plugin throws on spawn/parse error | **No (Observation-Only)**: mutations to `output.output` in `tool.execute.after` are silently ignored by runtime (`prompt.ts` reads `result.content`) | Use `tool.execute.before` for all blocking/secret-path defense; reserve `tool.execute.after` for Phase 1 audit logging only. |
| **Grok Build** (`grok-build`, formerly Cursor, rebranded Nov 30, 2026) | **TUI**: `~/.grok/hooks/*.json`, `.grok/hooks/*.json`<br>**Desktop App**: `~/.cursor/hooks.json`, `.cursor/hooks.json` | **TUI (PascalCase)**: `PreToolUse`, `PostToolUse`, `AfterShellExecution`<br>**Desktop (camelCase, `version: 1`)**: `preToolUse`, `beforeShellExecution`, `postToolUse`, `afterShellExecution` | `exit 2` + JSON `{"decision":"deny","reason":...}` | **Fail-open by default**; MUST set `"failClosed": true` | Supported via stdio JSON response where surface allows; verify per surface | Default `PreToolUse` timeout is **5s** (override to `10`s). Project hooks require `/hooks-trust` (`~/.grok/trusted_folders.toml`). Natively imports `.claude/settings.json` with precedence rules. |
| **GitHub Copilot** (`copilot`) | **User**: `${COPILOT_HOME:-~/.copilot}/hooks/*.json`<br>**Repo**: `.github/hooks/*.json` | `preToolUse`, `postToolUse`, `sessionStart` (`version: 1`) | JSON decision on `stdout` (`toolName`, `toolArgs`, `sessionId`, `workingDirectory` on `stdin`) | **Fail-open by default**; MUST set `"failClosed": true` | **Guidance/Audit only** (`postToolUse` receives `toolResult` and can inject context/audit, not full output redaction) | Uses platform-specific `"bash"` and `"powershell"` command keys (not `"command"`). Repo hooks must live on default branch for cloud agents. |
| **T3 Code** (`t3code`, `pingdotgg/t3code`) | `${T3CODE_HOME:-~/.t3code}/t3code-harness.json` + underlying provider configs | Control plane delegating to native provider hooks (Claude Code, Codex, Grok Build, Antigravity, OpenCode) | Enforced by armed underlying CLI hooks + `t3code-bridge.sh` verification | Inherits underlying CLI fail-closed posture | Inherits underlying CLI posture | On-demand MCP command servers (loaded on first use). Exposes `https://<host>/mcp` (Read-Only default). Native `AGENTS.md`/`CLAUDE.md` and provider hooks preserved inside T3 worktrees. |

---

## Key Engineering Takeaways for Phase 0 Implementation

1. **Upgrade Codex CLI (`targets/codex/`) to native `PreToolUse` hooks**: Codex CLI now supports native `PreToolUse` via `${CODEX_HOME:-~/.codex}/hooks.json` (`exit 2` blocks). `install.sh` must install the fail-closed hook wrapper and instruct the user to approve the hook hash via `/hooks`.
2. **Do not wire secret redaction into OpenCode `tool.execute.after`**: Because OpenCode ignores `output.output` mutations, focus `post-tool-secret-scrubber.py` output rewriting on **Claude Code** (`updatedToolOutput`), **Antigravity CLI** (`overwriteResult`), and **Grok Build** (where supported), and reserve OpenCode `tool.execute.after` / Copilot `postToolUse` for Phase 1 audit logging.
3. **Always set `"failClosed": true` on Grok Build and GitHub Copilot**: Both default to fail-open on crash or timeout.
4. **Respect platform-specific hook JSON keys**:
   - Grok Build TUI uses `"command"` + PascalCase (`PreToolUse`).
   - Grok Build Desktop App uses `"version": 1` + `"command"` + camelCase (`beforeShellExecution` / `preToolUse`).
   - GitHub Copilot uses `"version": 1` + `"bash"` / `"powershell"` + camelCase (`preToolUse` / `postToolUse`).
5. **Account for T3 Code's expanded provider roster**: `t3code-bridge.sh status` should inspect and report guard health across all 5 underlying CLIs (`claude`, `codex`, `opencode`, `agy`, `grok`).
