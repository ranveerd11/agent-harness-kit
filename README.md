# ShearPin (`shearpin`)

Reproducible, cross-platform **fail-closed runtime firewall**, **OS-level sandbox orchestrator**, **tamper-evident audit plane**, and **Asymmetric 4-Tier Engineering Harness** for terminal and desktop AI coding agents. Provision any macOS, Linux, or WSL2 machine deterministically from a single zero-dependency repository.

> **Package & CLI Rebrand (`v0.3.0`)**: Formerly `agent-harness-kit` (`harness-kit`). The primary CLI and PyPI/npm/Homebrew package is now **`shearpin`**; `harness-kit` remains installed as a deprecated compatibility shim through `v0.x` so existing local setups never break.

![ShearPin terminal workflow demo](docs/assets/demo-terminal.gif)

## Why ShearPin?

AI coding agents are fast, but unconstrained tool loops can leak secrets, run destructive git/filesystem commands, pollute commit history, or burn context window reading raw logs. **ShearPin** separates **deterministic mechanical guardrails (Tier 0)** from **tiered model orchestration (Tiers 1-3)** so every harness you use shares the same tested safety core.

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

- **Destructive commands & pipe-to-shell**: Blocks `git push --force` / `-f` / `--mirror` / `--delete`, `git reset --hard`, `git clean -f`, `git commit --no-verify`, `rm -rf /` or `$HOME`, `eval`, remote pipe-to-shell (`curl ... | sh`, `wget -O- ... | zsh`, `base64 -d | sh`, `bash <(curl ...)`), and parser-evasion tricks (multi-line smuggling, mid-word `#`, `env`/`sudo`/`bash -c` wrappers).
- **Secret exposure**: Blocks file and shell reads targeting `.env` / `.env.*` (while allowing `.env.example`, `.env.sample`, `.env.template`, `.env.test`, `.env.dist`), `~/.ssh`, `~/.aws`, `~/.gnupg`, private keys, `.netrc`, `.npmrc`, and `.pypirc`, paired with fail-open `PostToolUse` secret redaction across Claude Code, Antigravity CLI, and Grok Build.
- **Declarative Policy & Opt-In Domain Security Packs (`policy.yaml` / `.toml` / `.json`)**: Add custom `deny` / `ask` rules, repo-local `.harness-policy.*` files with strict monotonicity, and 5 opt-in fail-closed Domain Security Packs (`infra`, `database`, `cloud`, `containers`, `publish`) with remediation hints and scoped global exemptions. See [docs/policy.md](docs/policy.md).
- **Verifiable Local Audit Receipts (`harness-kit audit`)**: Append-only `0600` SHA-256 hash-chained JSONL log (`~/.local/state/agent-harness-kit/audit.jsonl`) with scrubbed previews, p50/p95 latency summaries, cryptographic `--verify-chain`, and `json`/`csv`/`sarif` exports.
- **Tier-0 Runaway-Loop Circuit Breaker**: Per-session sliding-window command-thrash (`N=4`) and edit-churn (`M=6`) detector that protects legitimate TDD edit-test cycles and halts stuck loops at 0 tokens with a Tier-3 `--checkpoint rabbit-hole` escalation directive.
- **Offline Pre-Session Repo Scanner (`harness-kit scan`)**: Fast, zero-dependency static scanner catching rogue repo-local hooks, shadow MCP servers, hidden BiDi/Tag Unicode or HTML-comment prompt injections, and suspicious install scripts before launching an agent in an untrusted repo.
- **OS-Level Sandbox Integration (`--with-sandbox` / `harness-kit sandbox`)**: Pairs Tier-0 intent hooks with deny-default macOS `sandbox-exec`, minimal Linux `bubblewrap` (`bwrap`), or `@anthropic-ai/sandbox-runtime` (`srt`) profiles, credential env scrubbing, SSH/Docker socket isolation, and live kernel escape probes.
- **Break-Glass `allow-once` & Working-Tree Rollback (`harness-kit allow-once` / `undo`)**: Nonce-HMAC 6-char short-code approvals (interactive TTY exact-command confirmation, atomic `flock` single-use consumption, compile-time non-overridable denylist) and isolated `0700` shadow-Git working-tree snapshots (`snapshot`, `undo`, `snapshots list|prune`) with secret exclusion and automatic pre-undo backups.
- **Team Policy Sync & CI Drift Action (`harness-kit sync` / `check-action`)**: Pull pinned-SHA org policy bundles with `https://`/`ssh://` allowlists, data-only validation, `harness-kit scan`, monotonic merge, and automatic rollback, plus a reusable composite GitHub Action (`check-action/action.yml`).
- **50-Case Adversarial Benchmark (`make benchmark`)**: Reproducible benchmark comparing prompt-only, naive regex, fail-open guards, and **ShearPin** (`50/50`, `47/47` attacks blocked, `0/3` false positives), paired with the live static lab at [ranveerd11.github.io/shearpin](https://ranveerd11.github.io/shearpin/).
- **Harness & Plugin Self-Tampering**: Blocks agent edits, mutating shell commands, and redirections targeting guard scripts, sibling modules, patterns, policy files, local audit/session state, manifests, plugins (`.claude-plugin/**`, `hooks/hooks.json`), `packages/npm/shearpin/**`, or hook configs across all 7 harness roots and repo `.github/hooks/agent-harness-guard.json`. Also blocks runner-wrapped self-approval (`shearpin`/`harness-kit`/`uvx`/`npx`/`pipx`/`bunx`/`pnpm dlx`/`node`/`python -m` `allow-once`/`undo`/`sync`).
- **Read-only subagent RBAC**: Child scouts and advisors run with `HFY_TIER_DEPTH=1` and `HFY_TIER_ROLE=scout|advisor`, mechanically denying non-read-only tools and preventing recursive dispatch loops.
- **Clean commit & PR hygiene**: Blocks forbidden tool attribution in `git commit`, `gh pr/issue`, and repo-local Git `commit-msg` hooks.

## Supported Harnesses & Control Surfaces

See [docs/harnesses.md](docs/harnesses.md) for the full Control-Plane Adapter Contract.

| Target | Config Root | Status | Primary Safety Boundary + Kit Guard |
|---|---|---|---|
| **Claude Code** (`claude-code`) | `~/.claude/` | Stable | `settings.json` `PreToolUse` (`.*`) fail-closed wrapper + fail-open `PostToolUse` secret scrubber + `permissions.deny` |
| **Antigravity CLI** (`antigravity`) | `~/.gemini/config/` | Stable | `hooks.json` `PreToolUse` (`*`) fail-closed wrapper + fail-open `PostToolUse` secret scrubber |
| **OpenAI Codex CLI** (`codex`) | `${CODEX_HOME:-~/.codex}/` | Stable | Native `PreToolUse` (`hooks.json`, `exit 2`, approve via `/hooks`) + Codex sandbox (`config.toml`) + `commit-msg` hook |
| **OpenCode** (`opencode`) | `${XDG_CONFIG_HOME:-~/.config}/opencode/` | Stable | OpenCode `permission.bash` rules + native TS `tool.execute.before` fail-closed plugin |
| **Grok Build** (`grok-build`, alias `cursor`) | `${GROK_HOME:-~/.grok}/` & `~/.cursor/` | Stable | TUI (`~/.grok/hooks/agent-harness-guard.json`) + Desktop (`~/.cursor/hooks.json`) with `"failClosed": true` & `exit 2` + `PostToolUse` scrubber |
| **GitHub Copilot** (`copilot`) | `${COPILOT_HOME:-~/.copilot}/` & `.github/hooks/` | Stable | User + repo `preToolUse` (`version: 1`, `"bash"` key, `"failClosed": true`) + `.github/copilot-instructions.md` |
| **T3 Code** (`t3code`) | `${T3CODE_HOME:-~/.t3code}/` | Stable | Control-plane bridge (`t3code-bridge.sh status --json` SHA-256 drift detection across all 7 targets) + `AGENTS.md` + `commit-msg` hook |

## Quickstart (~10 Seconds)

### Option A: Zero-Clone CLI (`uvx` / `pipx` / Homebrew / `npx`)

```bash
# Zero-clone via uvx:
uvx shearpin install --target auto
uvx shearpin doctor --target auto
uvx shearpin scan /path/to/untrusted-repo
uvx shearpin audit --since 7d --verify-chain

# Or install persistently via pipx:
pipx install shearpin
shearpin install --target auto
shearpin init-repo --target universal .
shearpin scan . --format sarif
shearpin audit --since 7d --format table
shearpin sandbox probe
shearpin snapshot --label pre-refactor && shearpin undo last --dry-run
shearpin sync --from https://github.com/my-org/harness-policies.git --ref <40-char-sha>
make benchmark

# Or via Homebrew:
brew install ranveerd11/tap/shearpin

# Or via npx (pinned SHA-256 wrapper):
npx shearpin --version
npx shearpin doctor --target auto
```

> **Claude Code Native Plugin**: Install directly inside Claude Code via `/plugin marketplace add ranveerd11/shearpin` and `/plugin install shearpin@shearpin` (use either the Claude Code plugin or `shearpin install --target claude-code`, not both simultaneously, to avoid duplicate hook execution and single-use `allow-once` token conflicts).
>
> **AAIF Skill (`skills.sh`)**: You can also install the standalone Tier-0 guard skill via `npx skills add ranveerd11/shearpin --skill fail-closed-agent-guard` (note: `skills.sh` fetches the latest unpinned skill over the network; prefer `uvx`/`pipx`, Homebrew, pinned `npx shearpin`, or a pinned Git checkout for air-gapped or pinned-SHA setups).

### Option B: Clone & Provision

#### 1. Prerequisites

- **Python >= 3.9** (zero external runtime dependencies for `install.sh` and `global-harness-guard.py`)
- **Git** and **Bash >= 3.2** (works on stock macOS, Ubuntu/Debian, Fedora, Arch, and WSL2)
- Optional: **Node.js >= 20** (for MCP servers like `openqodex`/`context-mode` and OpenCode TypeScript plugins), **pytest + pyyaml** (or `uv`) for running the test suite.

### 2. Clone & Provision

```bash
git clone https://github.com/ranveerd11/shearpin.git ~/.shearpin
cd ~/.shearpin

# Preview what will be installed (auto-detects CLIs/configs already on this machine)
./install.sh --target auto --dry-run

# Install core security guardrails + 6 core security/harness skills (default):
./install.sh --target auto
./install.sh --target claude-code,codex,opencode
# Include the 13 optional role/persona workflow skills:
./install.sh --target auto --with-workflow-skills
# Other options: --target all | --target both | --target antigravity | --target t3code
```

Optional flags:
- `--with-sandbox`: Generates declarative OS sandbox profile and verifies backend availability.
- `--with-workflow-skills`: Installs the 13 opt-in role/persona workflow skills (`core/optional-skills/`) alongside the 6 default core security/harness skills (`core/skills/`).
- `--install-mcp`: Registers pinned `openqodex` and `rea` MCP servers (supports `claude-code`, `antigravity`, `codex`, and `opencode`).
- `--install-context-mode`: Runs `context-mode setup` and re-applies `settings.json` hook ordering (`claude-code`).
- `--uninstall`: Cleanly removes manifest-managed files and managed config blocks while preserving your custom hooks, keys, skills, and settings.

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

`ShearPin` works standalone with **zero third-party runtime dependencies**. Core components (safety guard, secret scrubber, coding rules, 6 default security/harness skills, 13 opt-in workflow skills via `--with-workflow-skills`, project templates, and Git `commit-msg` hook) require only Python >= 3.9 and Bash.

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

Apache License, Version 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
