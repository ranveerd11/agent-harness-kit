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
| Harness self-tampering | Blocks write/edit tools, mutating shell commands (`rm`, `mv`, `cp`, `ln`, `chmod`, `sed`, `tee`, inline `python -c`), and shell redirections (`>`, `>>`) targeting guard scripts, patterns, plugins, or hook configs across all 5 harness roots (unless `HFY_ALLOW_HARNESS_EDIT=1` is explicitly set by the human operator). |
| Installer config corruption or symlink escape | `install.sh` aborts on invalid JSON, writes atomically via temp file + `os.replace`, creates timestamped backups, tracks files in `.harness-manifest.json`, and refuses destinations resolving outside the target root. |

## Known Limitations

- Static shell parsing cannot evaluate arbitrary dynamic shell variable expansion (`$CMD`) or runtime git aliases (`git -c alias.x=push`).
- Shell-level secret-read (`SHELL_READ_BINARIES`) and protected-file write (`REDIRECT_TARGET_RE`, `SHELL_MUTATE_BINARIES`, inline `python -c`) checks are **best-effort** guardrails: commands like `dd of=`, `install`, `xxd`, `od`, `strings`, or arbitrary script files are not statically sandboxes. Always rely on OS/container sandboxes as the primary security boundary.
- Codex CLI relies primarily on its OS sandbox (`--sandbox read-only` / `workspace-write`) and approval policy, with `global-harness-guard.py` acting as a secondary check via Git `commit-msg` hooks and `--check-cmd`.
