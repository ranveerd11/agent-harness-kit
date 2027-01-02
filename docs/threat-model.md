# Threat Model & Security Guarantees

## Design Principle: Defense-in-Depth Guardrail (Not a Kernel Sandbox)

`agent-harness-kit` is a **client-side mechanical guardrail** designed to catch high-impact agent mistakes, secret leaks, attribution leaks, and parser-evasion edge cases deterministically in `<50ms` before a tool call executes.

**It is NOT a substitute for OS/container sandboxes, least-privilege credentials, or remote branch protection.** Always pair it with:
- Native harness sandboxes and permission policies (Codex `sandbox_mode`, OpenCode `permission`, Claude Code `permissions.deny`).
- Remote Git branch protection and required CI status checks.
- Scoped, short-lived credentials.

## Covered Threat Vectors

| Vector | Enforcement Mechanism |
|---|---|
| Missing guard script, crash, timeout, or invalid JSON | Every hook wrapper (Claude Code shell wrapper, Antigravity shell wrapper, OpenCode TypeScript plugin) fails closed on spawn failure, non-zero exit, timeout, empty stdout, or unparseable JSON. |
| Missing or empty attribution patterns file | `resolve_patterns_path()` resolves relative to the installed guard script first, then `$HARNESS_ROOT` / `$HFY_PATTERNS_FILE`. If missing or empty, `evaluate_command()` and `--commit-msg` fail closed. |
| Multi-line command smuggling (`\n`, `;\n`, `&&\n`, `\r\n`, `\\\n`) | Single-pass POSIX shell preprocessor normalizes CRLF, strips unquoted line continuations, and splits on unquoted newline separators while preserving multi-line quoted arguments. |
| Mid-word `#` comment evasion (`x=a#b; rm -rf /`) | Preprocessor strips `#` comments strictly at POSIX word boundaries; `shlex` `commenters` is disabled. |
| Wrapper & subshell evasion (`sudo`, `env`, `timeout`, `bash -c`, `eval`) | `unwrap_command_prefix()` strips wrapper binaries and flags; `evaluate_command()` recursively inspects `-c` payloads up to depth 3; `eval` and dynamic subshells inside `git commit` are blocked. |
| Read-only subagent privilege escalation | Child scouts and advisors run with `HFY_TIER_DEPTH=1` and `HFY_TIER_ROLE=scout|advisor`, mechanically denying every tool outside native read-only allowlists across Claude Code, Antigravity, and OpenCode. |
| Secret file exposure | Blocks file tools and shell read/copy commands targeting `.env` / `.env.*` (except `.env.example`/`.sample`/`.template`/`.test`/`.dist`), `~/.ssh`, `~/.aws`, `~/.gnupg`, private keys (`id_rsa`, `id_ed25519`, etc.), `.netrc`, `.npmrc`, `.pypirc`, and OAuth credential files. |
| Harness self-tampering | Self-protection is enabled by default (unless `HFY_ALLOW_HARNESS_EDIT=1`), blocking write/edit tools, mutating shell commands (`rm`, `mv`, `cp`, `ln`, `chmod`, `sed`, `tee`, inline `python -c`), and shell redirections (`>`, `>>`) targeting guard scripts, sibling modules (`harness_{packs,audit,loop_breaker,scan,sandbox,allow_once,undo,sync}.py`), patterns, `.claude-plugin/**`, `hooks/hooks.json`, `packages/npm/shearpin/**`, policy files, local state (`~/.local/state/{agent-harness-kit,shearpin}/`), plugins, or hook configs across all 7 harness roots. Policy and state files remain protected even when `HFY_ALLOW_HARNESS_EDIT=1`. |
| Runner-wrapped CLI bypasses | Blocks agent invocations of `allow-once`, `undo`, `sync`, and `--disable` sandbox flags across `shearpin`, `harness-kit`, `agent-harness-kit`, absolute paths, `python -m`, `uvx`, `uv tool run`, `pipx run`, `npx`, `bunx`, `pnpm dlx`, `yarn dlx`, and `node` script wrappers, plus `SHEARPIN_BUNDLE_ROOT` / `HARNESS_KIT_BUNDLE_ROOT` env spoofing. |
| Sibling-module import hijacking | `global-harness-guard.py` prepends its own directory to `sys.path[0]`, verifies sibling module `__file__` directory containment and `HARNESS_SCHEMA_VERSION` handshake, and blocks `PYTHONSTARTUP` shell overrides. |
| Destructive infra/DB/cloud/container/publish ops | Opt-in fail-closed Domain Security Packs (`harness_packs.py`) enforce bounded static checks with structured `rule_id`s, remediation hints, heredoc/pipeline SQL inspection, and non-symlink bounded `-f` SQL file reads (`<=64 KiB`). |
| Tamper-evident local audit trail | `harness_audit.py` writes `0600` append-only SHA-256 hash-chained JSONL under `0700` state dir using a separate lockfile (`fcntl.flock`), scrubbing previews via `post-tool-secret-scrubber.py` before persistence and marking observation-only hooks with `enforcement: "none"`. |
| Runaway retry / edit-churn loops | `harness_loop_breaker.py` tracks sliding-window command repeats and per-path unverified edits per session, halting thrash at 0 tokens and injecting a deterministic Tier-3 `--checkpoint rabbit-hole` escalation directive while protecting legitimate TDD edit-test cycles. |
| Untrusted repository supply-chain traps | Offline `harness-kit scan` detects rogue repo-local hooks, shadow MCP servers, hidden BiDi/Tag/zero-width Unicode and HTML comment prompt injections, and suspicious install scripts without executing files or following symlinks, escaping ANSI/BiDi sequences in terminal output. |
| Installer config corruption or symlink escape | `install.sh` aborts on invalid JSON, writes atomically via temp file + `os.replace`, creates timestamped backups, tracks files in `.harness-manifest.json`, and refuses destinations resolving outside the target root. |

## Two-Layer Security Boundary (OS Sandbox + Tier-0 Hooks)

`agent-harness-kit` pairs **Layer 1 (OS-level sandboxing via `--with-sandbox`)** with **Layer 2 (Tier-0 fail-closed intent hooks)**:

| Layer | Enforcer | What It Stops |
|---|---|---|
| **Layer 1: OS Sandbox (`harness_sandbox.py`)** | macOS `sandbox-exec` (deny-default Seatbelt `.sb`), Linux `bubblewrap` (`bwrap`), or `@anthropic-ai/sandbox-runtime` (`srt`) | Raw filesystem escape outside workspace, kernel-level reads of `~/.ssh`/`~/.aws`/`~/.gnupg`/`~/.kube` and `$XDG_STATE_HOME/agent-harness-kit`, sensitive env var leakage, SSH/Docker socket access, and unauthorized egress (domain allowlists enforced via `srt` proxy only; native `sandbox-exec`/`bwrap` enforce network on/off only). |
| **Layer 2: Tier-0 Intent Hooks (`global-harness-guard.py`)** | PreToolUse/PostToolUse + Git hooks across all 7 harnesses | Destructive intent *inside* the workspace (`git push --force`, `terraform destroy`, `DROP TABLE`), AI attribution leaks, read-only subagent RBAC escape, runaway retry/edit-churn loops, and agent self-approval (`harness-kit allow-once`/`undo`/`sync`). |

## Sprint 2 Controls & Residual Risks

- **Break-Glass `allow-once` (`harness_allow_once.py`)**: Guard writes a `0600` per-challenge random nonce under `challenges/` and emits a 6-char Base32 HMAC code (`HMAC-SHA256(install_secret, nonce || binding_hash)`). `harness-kit allow-once` looks up pending challenges (rate-limited, <=5m expiry), requires an interactive human TTY echoing exact command bytes, and mints a `0600` HMAC-signed single-use approval token consumed atomically under `fcntl.flock` + rename/unlink. Non-overridable rules (self-protection, secret paths, RBAC, env spoofing, human-only CLIs) are compile-time monotonic and can never be overridden. **Residual risk**: without `--with-sandbox`, a same-UID agent executing arbitrary host code could still reach `install_secret` directly at the OS level; pair `allow-once` with `--with-sandbox` for full OS isolation.
- **Working-Tree Snapshots (`harness_undo.py`)**: Captures tracked edits, deletions, and untracked files into an isolated `0700` shadow Git object store under `$XDG_STATE_HOME/agent-harness-kit/snapshots/` using `--no-filters` and hardened Git env (`core.hooksPath=/dev/null`, `core.fsmonitor=false`, `GIT_CONFIG_NOSYSTEM=1`). Secret files (`.env*`, private keys) are excluded from snapshots and untouched during restore; escaping symlinks and submodules are skipped; an automatic pre-undo snapshot is taken before restoring.
- **Team Policy Sync (`harness_sync.py`) & CI Action (`check-action/action.yml`)**: Allows only `https://` and `ssh://` URLs, requires pinned 40-char/64-char commit SHAs by default, fetches with hooks/submodules disabled, restricts bundles to a strict data-only file allowlist (no symlinks, no scripts, <=64 KiB), runs `harness_scan.py`, enforces monotonic tighten-only merges, and rolls back from `0700` `sync-backups/` on error.

## Known Limitations

- Static shell parsing and Domain Security Packs are **best-effort static heuristics**, not an OS/kernel sandbox: they cannot evaluate arbitrary dynamic shell variable expansion (`$CMD`), obfuscated payloads, base64-encoded SQL strings, or runtime git aliases (`git -c alias.x=push`). SQL `-f <file>` inspection skips symlinks and files exceeding `64 KiB`.
- Shell-level secret-read (`SHELL_READ_BINARIES`) and protected-file write (`REDIRECT_TARGET_RE`, `SHELL_MUTATE_BINARIES`, inline `python -c`) checks are **best-effort** guardrails: commands like `dd of=`, `install`, `xxd`, `od`, `strings`, or arbitrary script files are not statically sandboxed. Always rely on OS/container sandboxes as the primary security boundary.
- Local hash-chained audit logs (`audit.jsonl`) are **tamper-evident**, not tamper-proof against a compromised host user: any process running outside the agent harness as the same OS user could truncate and re-chain the file unless anchored externally. Per-line `os.fsync()` is intentionally omitted to stay under the `<50ms` p95 latency budget (rotation triggers `fsync`); an abrupt OS crash could lose or tear the tail line (recovered cleanly on next append and flagged by `--verify-chain`).
- `redacted_preview` in `audit.jsonl` passes through the secret scrubber, but command arguments may still contain local file paths or task text; keep `audit.jsonl` at `0600` and treat it as sensitive local telemetry.
- Observation-only `PostToolUse` adapters (OpenCode `tool.execute.after` and `.github/hooks/` `postToolUse`) cannot rewrite tool output; they record `enforcement: "none"` audit entries and rely on `PreToolUse` blocking as the security boundary.
