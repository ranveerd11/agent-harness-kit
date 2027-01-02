# Declarative Policy (`policy.yaml` / `policy.toml` / `policy.json`)

`core/scripts/global-harness-guard.py` supports zero-dependency declarative policies so users and repositories can add custom `deny` and `ask` rules without editing Python source code.

## Discovery & Formats

- **Global policy**:
  - Explicit override: `HFY_POLICY_FILE=/path/to/policy.yaml` (if set and missing or invalid, the guard fails closed).
  - Default location (`v0.3.x`): `${XDG_CONFIG_HOME:-~/.config}/agent-harness-kit/` (kept as the single authoritative directory in `v0.3.0` to avoid dual-read shadowing; ShearPin self-protection blocks agent writes to both `agent-harness-kit` and `shearpin` XDG directories) containing **at most one** of `policy.yaml`, `policy.yml`, `policy.toml`, or `policy.json`.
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
# Opt-in fail-closed Domain Security Packs (canonical: core, infra, database, cloud, containers, publish; alias: package-publish)
packs:
  - core
  - infra
  - database
  - cloud
  - containers
  - publish

audit:
  enabled: true       # Append PreToolUse/PostToolUse JSONL receipts to XDG_STATE_HOME/agent-harness-kit/audit.jsonl
  hash_chain: true    # SHA-256 prev_hash -> entry_hash chain
  required: false     # Global-only opt-in: set true to fail closed if audit.jsonl is unwritable

circuit_breaker:
  enabled: true
  mode: enforce       # 'enforce' (mechanical deny) or 'advisory' (stderr warning; default on PreToolUse-only Codex)
  command_thrash_limit: 4
  edit_churn_limit: 6
  window_seconds: 600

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
  pack_rules:
    - rule_id: pack.infra.terraform-apply-auto-approve
      match: "^terraform apply -auto-approve -var-file=dev\\.tfvars$"
```

## Security Invariants

1. **Strict Monotonicity**:
   - Precedence: Built-in deny > Domain Security Packs > Repo-local deny > Global deny > Global `allow_safe_exceptions` > Repo-local ask > Global ask > Allow.
   - Repo-local `.harness-policy.*` files may **only tighten** protections:
     - `packs`: merged by set union (`package-publish` canonicalizes to `publish` at load; unknown packs fail closed).
     - `allow_safe_exceptions` (including `pack_rules`): strictly forbidden in repo-local policies (fails closed).
     - `allow_safe_exceptions.pack_rules`: global-only per-rule exemptions (`rule_id` + anchored `match`), applied **only** to globally-enabled packs (never weakens a pack enabled by repo-local policy or core built-ins), rejecting overly broad patterns and logging `exempted_by: "global"` in `audit.jsonl`.
     - `audit`: repo-local policies cannot disable `enabled`, `hash_chain`, or `required`.
     - `circuit_breaker`: repo-local policies cannot disable `enabled` or downgrade `mode` from `enforce` to `advisory`; limits merge via `min(command_thrash_limit)` / `min(edit_churn_limit)` (lower is tighter) and `max(window_seconds)` (wider rolling window is tighter).
   - `allow_safe_exceptions.commands` uses `re.fullmatch` on a single normalized command segment (never a whole compound command line), and can never weaken built-in fail-closed rules (`git push --force`, `git reset --hard`, secret paths, pipe-to-shell, forbidden attribution, harness self-protection).
2. **Protocol-Aware `ask` Mapping**:
   - Claude Code emits native `permissionDecision: "ask"`.
   - Antigravity and OpenCode map `ask` to `deny` (prefixed with `Requires approval:`) so protocols without native interactive `ask` remain fail-closed.
   - `--check-cmd` exits `1` for both `deny` and `ask`.
   - Across multi-segment commands and `ctx_batch`, `deny` anywhere always overrides an earlier `ask`.
3. **Bounded Input & Self-Protection**:
   - Policy files must be regular files (`<= 64 KB`), with `<= 100` rules per list, regex length `<= 200` chars, and nested-quantifier ReDoS rejection. Command segments exceeding `8 KB` when command policy rules are active fail closed rather than silently truncating.
   - Path rules (`deny.paths`, `ask.paths`) are enforced on file Read/Write tools, MCP path arguments, shell redirection targets, and shell read/mutate binary operands.
   - Global policy files, `HFY_POLICY_FILE`, repo-local `.harness-policy.*` files, and `${XDG_STATE_HOME:-~/.local/state}/{agent-harness-kit,shearpin}/` (`audit.jsonl` and `sessions/`) are unconditionally protected from agent writes, deletes, moves, and redirections (even when `HFY_ALLOW_HARNESS_EDIT=1`).
   - Inline `HFY_POLICY_FILE=`, `HFY_AUDIT_*`, `HFY_SESSION_ID=`, `HFY_STATE_DIR=`, `XDG_CONFIG_HOME=`, `XDG_STATE_HOME=`, `SHEARPIN_BUNDLE_ROOT=`, `HARNESS_KIT_BUNDLE_ROOT=`, and `PYTHONSTARTUP=` overrides inside shell commands are blocked.

## Manual Recovery

## Sprint 2 Policy Sections (Schema 1.2.0)

Policies (`version: 1`) optionally accept four Sprint 2 top-level sections, all governed by strict monotonicity (repo-local `.harness-policy.*` files can only tighten, never weaken):

```yaml
version: 1
sandbox:
  required: false        # repo-local may tighten false -> true; cannot set false
  backend: auto          # auto | srt | sandbox-exec | bwrap
  network: off           # off | allowlist | on (repo-local cannot widen)
  allowed_domains:
    - github.com
    - pypi.org
allow_once:
  enabled: true          # repo-local may disable (false), cannot re-enable if global is false
  max_ttl_seconds: 120   # 10..300 (repo-local takes min, cannot raise)
  challenge_ttl_seconds: 300
undo:
  auto_snapshot: false   # off by default to preserve <50ms hot-path SLO
  max_snapshots: 20      # 1..100
  max_age_days: 7        # 1..30
sync:
  require_sha: true      # repo-local cannot set false
  allowed_urls:
    - https://github.com/my-org/harness-policies.git
```

## Recovery

If a typo in your policy file causes the guard to fail closed, edit or remove the policy file directly from your own terminal outside the agent session (e.g., `$EDITOR ~/.config/agent-harness-kit/policy.yaml`).
