# ShearPin Threat Model & Security Guarantees

## Design Principle: Two-Layer Defense-in-Depth

**ShearPin** (`shearpin`, compat alias `harness-kit`) pairs **Layer 1 (OS-level sandboxing via `harness_sandbox.py` / `--with-sandbox`)** with **Layer 2 (Tier-0 fail-closed intent hooks in `global-harness-guard.py`)** to stop high-impact agent mistakes, secret leaks, parser bypasses, and supply-chain traps deterministically in `<50ms`.

Always combine ShearPin with least-privilege, short-lived credentials and remote Git branch protection.

## Covered Threat Vectors

| Vector | Enforcement Mechanism |
|---|---|
| Missing guard script, crash, timeout, or invalid JSON | Every hook wrapper (Claude Code, Antigravity, Codex, OpenCode TS plugin, Grok Build, Copilot, and `.claude-plugin` hooks) fails closed (`exit 2` / explicit deny) on spawn failure, non-zero exit, timeout, empty stdout, or unparseable JSON. |
| Missing or empty attribution patterns file | `resolve_patterns_path()` resolves relative to the guard script first, then `$HARNESS_ROOT` / `$HFY_PATTERNS_FILE`; missing/empty patterns fail closed. |
| Multi-line command smuggling & mid-word `#` evasion | Single-pass POSIX shell preprocessor normalizes CRLF, strips unquoted line continuations, splits unquoted newlines while preserving multi-line quoted arguments, and strips `#` strictly at POSIX word boundaries. |
| Wrapper, runner & subshell evasion | Unwraps `sudo`, `env`, `timeout`, `nice`, `nohup`, `exec`; recursively inspects `-c` payloads (depth 3); blocks `eval`, dynamic subshells inside `git commit`, and runner-wrapped human-only CLIs (`shearpin`, `harness-kit`, `uvx`, `pipx run`, `npx`, `bunx`, `pnpm dlx`, `node`, `python -m`). |
| Read-only subagent privilege escalation | Child scouts and advisors run with `HFY_TIER_DEPTH=1` and `HFY_TIER_ROLE=scout|advisor`, mechanically denying every tool outside native read-only allowlists. |
| Secret file exposure & output leakage | Blocks reads/copies targeting `.env*` (except `.env.example`/`.sample`/`.template`/`.test`/`.dist`), `~/.ssh`, `~/.aws`, `~/.gnupg`, private keys, `.netrc`, `.npmrc`, `.pypirc`, paired with fail-open `PostToolUse` secret redaction (`post-tool-secret-scrubber.py`). |
| Harness & plugin self-tampering | Self-protection is **enabled by default** (unless `HFY_ALLOW_HARNESS_EDIT=1`), blocking edits/mutations to guard scripts, sibling modules, hook configs, `.claude-plugin/**`, `hooks/hooks.json`, and `packages/npm/shearpin/**`. Policy files and local state (`agent-harness-kit` and `shearpin` XDG dirs) remain unconditionally protected even when `HFY_ALLOW_HARNESS_EDIT=1`. |
| Sibling-module import hijacking | `global-harness-guard.py` prepends its own directory to `sys.path[0]`, verifies sibling `__file__` containment and `HARNESS_SCHEMA_VERSION`, and blocks `PYTHONSTARTUP`, `SHEARPIN_BUNDLE_ROOT`, and `HARNESS_KIT_BUNDLE_ROOT` shell overrides. |
| Destructive infra/DB/cloud/container/publish ops | Opt-in fail-closed Domain Security Packs (`harness_packs.py`) enforce bounded static checks with `rule_id`s, remediation hints, heredoc/pipeline SQL inspection, and bounded non-symlink `-f` SQL reads (`<=64 KiB`). |
| Tamper-evident local audit trail | `harness_audit.py` writes `0600` append-only SHA-256 hash-chained JSONL under `0700` state dir with `fcntl.flock` locking and scrubbed previews. |
| Runaway retry / edit-churn loops | `harness_loop_breaker.py` halts repeated command thrash and unverified edit churn at 0 tokens while protecting legitimate TDD edit-test cycles. |
| Untrusted repository supply-chain traps | Offline `harness_scan.py` (`shearpin scan`) detects rogue repo-local hooks, shadow MCP servers, hidden BiDi/Tag/zero-width Unicode and HTML-comment prompt injections, and suspicious install scripts without executing files or following symlinks. |
| OS filesystem / socket / env escape | `harness_sandbox.py` (`shearpin sandbox`) enforces deny-default macOS Seatbelt (`sandbox-exec`), minimal Linux `bubblewrap` (`bwrap`), or `@anthropic-ai/sandbox-runtime` (`srt`), denying `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, harness state/config dirs, and SSH/Docker sockets. |
| Break-glass self-approval | `harness_allow_once.py` (`shearpin allow-once`) mints `0600` nonce-HMAC 6-char short codes requiring interactive human `/dev/tty` exact-command confirmation, rate-limited lookup, atomic `flock` single-use consumption, and a compile-time non-overridable denylist. |
| Accidental workspace damage | `harness_undo.py` (`shearpin snapshot` / `undo`) stores working-tree checkpoints in an isolated `0700` shadow Git object store with hardened Git env, excluding secret files and taking an automatic pre-undo safety snapshot. |
| Untrusted team policy bundles | `harness_sync.py` (`shearpin sync`) allows only `https://`/`ssh://` URLs, requires pinned 40/64-char SHAs by default, validates data-only allowlisted files (`<=64 KiB`, no symlinks), runs `harness_scan`, enforces monotonic tighten-only merges, and rolls back on error. |

## Known Limitations

- Static shell parsing and Domain Security Packs are best-effort static heuristics, not a kernel sandbox; always pair with `shearpin sandbox` (`--with-sandbox`) or container isolation for untrusted code.
- Without `--with-sandbox`, a same-UID agent executing arbitrary host code could reach local `install_secret` at the OS level; pair `allow-once` with OS sandboxing for full isolation.
- Local hash-chained `audit.jsonl` is tamper-evident against agent runs, not tamper-proof against a compromised host OS user unless anchored externally.
- Observation-only `PostToolUse` adapters (OpenCode `tool.execute.after`, Copilot `postToolUse`) record `enforcement: "none"` audit entries and rely on `PreToolUse` blocking as the security boundary.
