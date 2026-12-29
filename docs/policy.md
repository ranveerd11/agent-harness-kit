# Declarative Policy (`policy.yaml` / `policy.toml` / `policy.json`)

`core/scripts/global-harness-guard.py` supports zero-dependency declarative policies so users and repositories can add custom `deny` and `ask` rules without editing Python source code.

## Discovery & Formats

- **Global policy**:
  - Explicit override: `HFY_POLICY_FILE=/path/to/policy.yaml` (if set and missing or invalid, the guard fails closed).
  - Default location: `${XDG_CONFIG_HOME:-~/.config}/agent-harness-kit/` containing **at most one** of `policy.yaml`, `policy.yml`, `policy.toml`, or `policy.json`.
  - Multiple candidate files in the same directory fail closed to prevent silent shadowing.
- **Repo-local policy**:
  - Searches from `cwd` up to the nearest `.git` boundary (directory or worktree file) for `.harness-policy.{yaml,yml,toml,json}` (if outside a Git repo, checks `cwd` only).
  - All discovered repo-local layers are merged monotonically from repo root down to `cwd`.
- **Format notes**:
  - **JSON** (`.json`): portable across all Python 3.9+ interpreters.
  - **YAML** (`.yaml`/`.yml`): strict safe subset (zero third-party dependencies); rejects duplicate keys, tabs, block scalars (`|`, `>`), anchors/aliases/tags, merge keys (`<<`), and ambiguous unquoted YAML 1.1 booleans/nulls.
  - **TOML** (`.toml`): uses stdlib `tomllib` on Python 3.11+. On Python 3.9-3.10, a `.toml` policy fails closed with a clear message advising `.json` or `.yaml`.

## Schema (Version 1)

```yaml
version: 1
# Reserved for Phase 1 opt-in domain security packs (must be empty in Phase 0)
packs: []

deny:
  commands:
    - "\\bterraform\\s+destroy\\b"
  paths:
    - "*.pem"
    - "secrets/**"
  protected_branches:
    - "prod"
    - "release/*"

ask:
  commands:
    - "\\bnpm\\s+publish\\b"
  paths:
    - "*/infra/*"

# Global policy ONLY (forbidden in repo-local .harness-policy.*)
allow_safe_exceptions:
  commands:
    - "custom-tool --dry-run"
  paths:
    - "fixtures/*.pem"
  allowed_branches:
    - "staging"
```

## Security Invariants

1. **Strict Monotonicity**:
   - Precedence: Built-in deny > Repo-local deny > Global deny > Global `allow_safe_exceptions` (cancels `global-custom` hits only) > Repo-local ask > Global ask > Allow.
   - Repo-local `.harness-policy.*` files may **only tighten** protections. Any non-empty `allow_safe_exceptions` in a repo-local policy fails closed.
   - `allow_safe_exceptions.commands` uses `re.fullmatch` on a single normalized command segment (never a whole compound command line), and can never weaken built-in fail-closed rules (`git push --force`, `git reset --hard`, secret paths, pipe-to-shell, forbidden attribution, harness self-protection).
2. **Protocol-Aware `ask` Mapping**:
   - Claude Code emits native `permissionDecision: "ask"`.
   - Antigravity and OpenCode map `ask` to `deny` (prefixed with `Requires approval:`) so protocols without native interactive `ask` remain fail-closed.
   - `--check-cmd` exits `1` for both `deny` and `ask`.
   - Across multi-segment commands and `ctx_batch`, `deny` anywhere always overrides an earlier `ask`.
3. **Bounded Input & Self-Protection**:
   - Policy files must be regular files (`<= 64 KB`), with `<= 100` rules per list, regex length `<= 200` chars, and nested-quantifier ReDoS rejection. Command segments exceeding `8 KB` when command policy rules are active fail closed rather than silently truncating.
   - Path rules (`deny.paths`, `ask.paths`) are enforced on file Read/Write tools, MCP path arguments, shell redirection targets, and shell read/mutate binary operands.
   - Global policy files, `HFY_POLICY_FILE`, and repo-local `.harness-policy.*` files are unconditionally protected from agent writes, deletes, moves, and redirections (even when `HFY_ALLOW_HARNESS_EDIT=1`).
   - Inline `HFY_POLICY_FILE=` and `XDG_CONFIG_HOME=` overrides inside shell commands are blocked.

## Manual Recovery

If a typo in your policy file causes the guard to fail closed, edit or remove the policy file directly from your own terminal outside the agent session (e.g., `$EDITOR ~/.config/agent-harness-kit/policy.yaml`).
