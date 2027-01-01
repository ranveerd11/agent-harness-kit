# Third-Party Notices & Credits

`agent-harness-kit` is licensed under the Apache License, Version 2.0 (see [LICENSE](LICENSE) and [NOTICE](NOTICE)), and integrates with or provides optional adapters/skills for several independent third-party open-source projects. All third-party tools, MCP servers, and skills remain the property of their respective authors and are governed by their own licenses.

## Integrated Third-Party Tools & MCP Servers

Pinned versions in [versions.lock](versions.lock) are optional integrations installed only when requested via `--install-mcp` or `--install-context-mode` (or invoked explicitly by the user):

- **OpenQodex** (`openqodex`, Apache-2.0) - Local-first multi-scanner code review, AST code-graph MCP server, and pre-push receipt verification.
  - Website / Package: https://openqodex.com (`npm: openqodex`)
  - Used by: `core/skills/openqodex/SKILL.md`, `core/scripts/openqodex-push-gate.py`, `targets/antigravity/openqodex-agy-review.py`
- **context-mode** by mksglu - Sandboxed tool execution and SQLite FTS5 session-memory MCP server/plugin.
  - Repository / Package: https://github.com/mksglu/context-mode (`npm: context-mode`)
  - Used by: `install.sh --install-context-mode`
- **Reverse Engineer Anything (REA)** by morluto (`rea-agents`) - Multi-platform reverse-engineering MCP server and skill documentation.
  - Repository / Package: https://github.com/morluto/rea (`npm: rea-agents`)
  - Used by: `core/skills/reverse-engineer-anything/`, `install.sh --install-mcp`

## Optional User-Installed Skills (`~/.agents/skills/`)

`agent-harness-kit` does **not** vendor third-party skills installed under `~/.agents/skills/`. When present on your machine, `install.sh` creates manifest-tracked symlinks so your installed skills are available across harnesses. Optional bridge scripts in this repository (`core/scripts/modern-web-bridge.py`, `targets/claude-code/hallmark-claude-review.py`, `targets/antigravity/hallmark-agy-review.py`) only activate if you install the corresponding upstream skill (for example `modern-web-guidance` or `hallmark`).

## Supported Harnesses & Control Surfaces

`agent-harness-kit` is an independent community project and is not affiliated with or endorsed by the maintainers of the supported harnesses:

- **Claude Code** (Anthropic) - https://github.com/anthropics/claude-code
- **Antigravity CLI** (Google)
- **OpenAI Codex CLI** (OpenAI) - https://github.com/openai/codex
- **OpenCode** - https://opencode.ai
- **T3 Code** (Ping Labs / pingdotgg) - https://github.com/pingdotgg/t3code
