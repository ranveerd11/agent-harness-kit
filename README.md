# agent-harness-kit

Reproducible, cross-platform **Asymmetric 4-Tier Engineering Harness** and **fail-closed safety guardrails** for terminal and desktop AI coding agents. Provision any macOS, Linux, or WSL2 machine deterministically from a single repository.

## Supported Harnesses & Control Surfaces

| Target | Config Root | Status | Primary Safety Boundary + Kit Guard |
|---|---|---|---|
| **Claude Code** (`claude-code`) | `~/.claude/` | Stable | `settings.json` `PreToolUse` (`.*`) fail-closed wrapper + `permissions.deny` |
| **Antigravity CLI** (`antigravity`) | `~/.gemini/config/` | Stable | `hooks.json` `PreToolUse` (`*`) fail-closed wrapper |
| **OpenAI Codex CLI** (`codex`) | `${CODEX_HOME:-~/.codex}/` | Stable | Codex native sandbox (`config.toml` managed block) + `--check-cmd` / Git `commit-msg` hook |
| **OpenCode** (`opencode`) | `${XDG_CONFIG_HOME:-~/.config}/opencode/` | Stable | OpenCode `permission.bash` rules + native TS `tool.execute.before` fail-closed plugin |
| **T3 Code** (`t3code`) | `${T3CODE_HOME:-~/.t3code}/` | Experimental | Control-plane bridge (read-only toward local CLIs) + portable `AGENTS.md` + Git `commit-msg` hook |

## Quickstart (~2 Minutes)

### 1. Prerequisites
- **Python >= 3.9** (zero external runtime dependencies for `install.sh` and `global-harness-guard.py`)
- **Git** and **Bash >= 3.2** (works on stock macOS, Ubuntu/Debian, Fedora, Arch, and WSL2)
- Optional: **Node.js >= 20** (for MCP servers like `openqodex`/`context-mode` and OpenCode TypeScript plugins), **pytest + pyyaml** (or `uv`) for running the test suite.

### 2. Clone & Provision

```bash
git clone https://github.com/ranveerd11/agent-harness-kit.git ~/.agent-harness-kit
cd ~/.agent-harness-kit

# Preview what will be installed (auto-detects CLIs/configs already on this machine)
./install.sh --target auto --dry-run

# Install for detected harnesses, or specify explicit targets:
./install.sh --target claude-code,codex,opencode
# Other options: --target all | --target antigravity | --target t3code | --uninstall
```

Optional flags:
- `--install-mcp`: Registers pinned `openqodex` and `rea` MCP servers (supports `claude-code`, `antigravity`, `codex`, and `opencode`).
- `--install-context-mode`: Runs `context-mode setup` and re-applies `settings.json` hook ordering (`claude-code`).
- `--uninstall`: Cleanly removes manifest-managed files and managed config blocks while preserving your custom hooks, keys, and settings.

### 3. Verify Your Machine

```bash
./verify-machine.sh --target claude-code --skip-live
# Or verify all installed targets:
./verify-machine.sh --target all --skip-live
```

Omit `--skip-live` to also run `tier-dispatch.sh validate-models` against your locally installed CLIs.

## Bootstrapping a Project Repository

```bash
# Universal mode: creates AGENTS.md, symlinks CLAUDE.md and GEMINI.md -> AGENTS.md,
# and installs a worktree-aware Git commit-msg attribution hook:
~/.claude/templates/setup-project.sh --target universal /path/to/repo

# Or target a specific harness:
~/.codex/templates/setup-project.sh --target codex /path/to/repo
```

Pass `--dry-run` first to preview changes without writing files.

## Keeping Multiple Machines in Sync

```bash
cd ~/.agent-harness-kit
git pull --ff-only
./install.sh --target auto
./verify-machine.sh --target auto --skip-live
```

Re-running `install.sh` is **zero-churn and idempotent**: unchanged files are not rewritten, stale files from previous versions are automatically removed via `.harness-manifest.json`, and existing JSON/TOML configs are backed up before any atomic write.

## Third-Party Tools, Skills & Credits

`agent-harness-kit` works standalone (the core guard, installer, rules, and tests have zero third-party runtime dependencies), and optionally integrates with independent open-source tools and skills:

| Project | Role in Harness | How It Is Used |
|---|---|---|
| **[OpenQodex](https://openqodex.com)** (`openqodex`, Apache-2.0) | Local 22-scanner code review, AST code graph MCP, and pre-push receipt gate | Bundled skill (`core/skills/openqodex/`), push-gate script, and optional `--install-mcp` registration |
| **[context-mode](https://github.com/mksglu/context-mode)** by mksglu | Sandboxed tool execution & SQLite FTS5 context compression | Optional `--install-context-mode` setup |
| **[Reverse Engineer Anything (REA)](https://github.com/morluto/rea)** by morluto (`rea-agents`) | Binary, mobile, Electron/JS, and runtime reverse-engineering MCP | Bundled skill (`core/skills/reverse-engineer-anything/`) and optional `--install-mcp` registration |
| **User-installed `~/.agents/skills/`** (e.g., `modern-web-guidance`, `hallmark`, `unslop`) | Optional domain skills installed separately by the user | Not vendored; auto-symlinked if present, with optional local review bridges |

See [NOTICE.md](NOTICE.md) for full third-party attribution, upstream links, and license notices.

## Documentation

- [Architecture & 4-Tier Model](docs/architecture.md)
- [Harness Configuration & Protocol Matrix](docs/harnesses.md)
- [Threat Model & Security Guarantees](docs/threat-model.md)
- [Third-Party Notices & Credits](NOTICE.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)

## License

MIT License. See [LICENSE](LICENSE).
