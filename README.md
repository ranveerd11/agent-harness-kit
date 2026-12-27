# agent-harness-kit

Reproducible, cross-platform **Asymmetric 4-Tier Engineering Harness** and **fail-closed safety guardrails** for terminal and desktop AI coding agents. Provision any macOS, Linux, or WSL2 machine deterministically from a single zero-dependency repository.

## Why agent-harness-kit?

AI coding agents are fast, but unconstrained tool loops can leak secrets, run destructive git/filesystem commands, pollute commit history, or burn context window reading raw logs. `agent-harness-kit` separates **deterministic mechanical guardrails (Tier 0)** from **tiered model orchestration (Tiers 1-3)** so every harness you use shares the same tested safety core.

```text
+-----------------------------------------------------------------------+
| Tier 0: Mechanical Safety Gate (0 tokens, <50ms, fail-closed)         |
|  - PreToolUse guard (shell, file tools, direct & wrapped MCP calls)   |
|  - Secret-path & PostToolUse secret redaction                         |
|  - Harness self-protection & Git commit-msg / pre-push receipt gates  |
+-----------------------------------+-----------------------------------+
                                    |
        +---------------------------+---------------------------+
        v                                                       v
+-------------------------------+       +-------------------------------+
| Tier 1A: Read-Only Scouts     |       | Tier 1B: Fresh-Context Review |
|  Parallel discovery (<45 line |       |  AST/security scanners &      |
|  digests, read-only allowlist)|       |  optional visual bridges      |
+---------------+---------------+       +---------------+---------------+
                +-------------------+-------------------+
                                    v
                +---------------------------------------+
                | Tier 2: Lead Builder                  |
                |  Single-writer Red-Green-Refactor TDD |
                +-------------------+-------------------+
                                    v
                +---------------------------------------+
                | Tier 3: On-Call Strategic Advisor     |
                |  Checkpoints: plan, rabbit-hole, diff |
                |  Optional --deep cross-vendor review  |
                +---------------------------------------+
```

### Protected Out of the Box

- **Destructive commands**: Blocks `git push --force` / `-f` / `--mirror` / `--delete`, `git reset --hard`, `git clean -f`, `git commit --no-verify`, `rm -rf /` or `$HOME`, `eval`, and parser-evasion tricks (multi-line smuggling, mid-word `#`, `env`/`sudo`/`bash -c` wrappers).
- **Secret exposure**: Blocks file and shell reads targeting `.env` / `.env.*` (while allowing `.env.example`, `.env.sample`, `.env.template`, `.env.test`, `.env.dist`), `~/.ssh`, `~/.aws`, `~/.gnupg`, private keys, `.netrc`, `.npmrc`, and `.pypirc`.
- **Harness self-tampering**: Blocks agent edits, mutating shell commands, and redirections targeting guard scripts, patterns, plugins, or hook configs across all 5 harness roots.
- **Read-only subagent RBAC**: Child scouts and advisors run with `HFY_TIER_DEPTH=1` and `HFY_TIER_ROLE=scout|advisor`, mechanically denying non-read-only tools and preventing recursive dispatch loops.
- **Clean commit & PR hygiene**: Blocks forbidden tool attribution in `git commit`, `gh pr/issue`, and repo-local Git `commit-msg` hooks.

## Supported Harnesses & Control Surfaces

| Target | Config Root | Status | Primary Safety Boundary + Kit Guard |
|---|---|---|---|
| **Claude Code** (`claude-code`) | `~/.claude/` | Stable | `settings.json` `PreToolUse` (`.*`) fail-closed wrapper + `permissions.deny` |
| **Antigravity CLI** (`antigravity`) | `~/.gemini/config/` | Stable | `hooks.json` `PreToolUse` (`*`) fail-closed wrapper + fail-open `PostToolUse` secret scrubber |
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
./install.sh --target auto
./install.sh --target claude-code,codex,opencode
# Other options: --target all | --target both | --target antigravity | --target t3code
```

Optional flags:
- `--install-mcp`: Registers pinned `openqodex` and `rea` MCP servers (supports `claude-code`, `antigravity`, `codex`, and `opencode`).
- `--install-context-mode`: Runs `context-mode setup` and re-applies `settings.json` hook ordering (`claude-code`).
- `--uninstall`: Cleanly removes manifest-managed files and managed config blocks while preserving your custom hooks, keys, and settings.

### 3. Verify Your Machine

```bash
# Auto-detect installed targets and run fail-closed probes + test suite:
./verify-machine.sh --target auto --skip-live

# Fast health check (skip pytest, run fail-closed probes only):
./verify-machine.sh --target auto --skip-live --skip-tests

# Or verify explicit targets (omit --skip-live to also run validate-models against local CLIs):
./verify-machine.sh --target claude-code,codex --skip-live
```

## Customizing Models & Cross-Vendor Advisors

Each installed harness stores its model mapping in `<harness-root>/harness/models.env`:

| Target | Model Registry Path | How to Discover Valid Slugs |
|---|---|---|
| `claude-code` | `~/.claude/harness/models.env` | Claude aliases (`haiku`, `sonnet`, `opus`) or full model IDs + `*_EFFORT` (`low`/`medium`/`high`/`max`) |
| `antigravity` | `~/.gemini/config/harness/models.env` | Run `agy models` to list available slugs on your account |
| `codex` | `${CODEX_HOME:-~/.codex}/harness/models.env` | Any model slug enabled on your OpenAI/Codex account |
| `opencode` | `${XDG_CONFIG_HOME:-~/.config}/opencode/harness/models.env` | OpenCode `provider/model` format configured in your providers |

You can also configure a **cross-vendor `--deep` advisor** in `models.env` (supported by `claude-code`, `codex`, and `opencode`):

```bash
# Example inside ~/.claude/harness/models.env
CROSS_VENDOR_ADVISOR_CMD="codex exec --sandbox read-only"
```

Then invoke a fresh-context audit at any checkpoint:

```bash
~/.claude/scripts/tier-dispatch.sh advisor --checkpoint plan --cwd "$(pwd)" -- "<plan summary>"
~/.claude/scripts/tier-dispatch.sh advisor --checkpoint diff --deep --cwd "$(pwd)" -- "$(git diff --stat)"
```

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

Re-running `install.sh` is **zero-churn and idempotent**: unchanged files are not rewritten, stale files from previous versions are automatically removed via `.harness-manifest.json`, and existing JSON/TOML configs are backed up (`*.YYYYMMDD-HHMMSS.bak`) before any atomic write.

## Core vs. Optional Third-Party Integrations

`agent-harness-kit` works standalone with **zero third-party runtime dependencies**. Core components (safety guard, secret scrubber, coding rules, 20 workflow skills, project templates, and Git `commit-msg` hook) require only Python >= 3.9 and Bash.

Optional integrations are enabled only when requested or when the corresponding user skill is present:

| Integration | Activation | Role |
|---|---|---|
| **[OpenQodex](https://openqodex.com)** (`openqodex`, Apache-2.0) | `--install-mcp` / pre-push hook | Local 22-scanner code review, AST code graph MCP, and pre-push receipt gate |
| **[context-mode](https://github.com/mksglu/context-mode)** by mksglu | `--install-context-mode` | Sandboxed tool execution & SQLite FTS5 context compression |
| **[Reverse Engineer Anything (REA)](https://github.com/morluto/rea)** by morluto | `--install-mcp` | Binary, mobile, Electron/JS, and runtime reverse-engineering MCP |
| **User-installed `~/.agents/skills/`** (e.g., `modern-web-guidance`, `hallmark`, `unslop`) | Auto-detected if present | Not vendored; auto-symlinked if present, and their optional bridge scripts (`modern-web-bridge.py`, `hallmark-*-review.py`) are installed only when those skill directories exist |

See [NOTICE.md](NOTICE.md) for full third-party attribution, upstream links, and license notices.

## Troubleshooting & FAQ

- **How do I temporarily edit a protected harness file myself via an agent?**
  Set `HFY_ALLOW_HARNESS_EDIT=1` in your shell environment for that session. By default, agents are blocked from modifying guard scripts, patterns, plugins, or hook configs.
- **How do I roll back a config change or uninstall cleanly?**
  Run `./install.sh --target auto --uninstall` to remove all manifest-tracked files and managed config blocks without touching your custom settings. Timestamped backups (`*.YYYYMMDD-HHMMSS.bak`) are saved alongside modified JSON/TOML configs before any write.
- **Does this work on WSL2?**
  Yes. Run `./install.sh` inside your Linux WSL2 home directory (`$HOME`), not `/mnt/c`, to preserve POSIX file permissions and symlinks.
- **How do I run the test suite and linters locally?**
  ```bash
  make check   # runs bash -n, shellcheck (if installed), and pytest (via python3 or uv)
  ```

## Documentation

- [Architecture & 4-Tier Model](docs/architecture.md)
- [Harness Configuration & Protocol Matrix](docs/harnesses.md)
- [Threat Model & Security Guarantees](docs/threat-model.md)
- [Third-Party Notices & Credits](NOTICE.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)

## License

MIT License. See [LICENSE](LICENSE).
