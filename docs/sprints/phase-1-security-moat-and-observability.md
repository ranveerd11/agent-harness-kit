# Phase 1 Sprint: Security Moat, Auditability & Cost Control

- **Parent Strategy**: [Competitor Analysis & Product Strategy (Path C)](../competitor_analysis.md)
- **Prerequisite**: [Phase 0 Sprint - Reach, Parity & Policy Foundation](phase-0-reach-and-foundation.md)
- **Target Window**: Months 1-3
- **Strategic Theme**: Build an unmistakable technical moat over fail-open command blockers (DCG) and prompt-only skill collections (ECC/Superpowers) by delivering modular fail-closed domain security packs, verifiable hash-chained audit logs, a 0-token runaway-loop circuit breaker, and pre-session untrusted repository scanning.

---

## Sprint Goals

1. Close the domain-coverage gap against specialized blockers with opt-in, fail-closed **Domain Security Packs** (Infra, DB, Cloud, Containers, Package Publishing).
2. Make every Tier-0 security decision auditable and tamper-evident via an append-only, **SHA-256 hash-chained local audit log** (`harness-kit audit`).
3. Attack the #1 developer cost complaint (runaway agent loops and $200-$2,000/mo token bills) using a **0-token Tier-0 Runaway-Loop Circuit Breaker**.
4. Defend against indirect prompt injection and supply-chain traps in third-party repos before an agent ever opens them via **`harness-kit scan`**.

---

## Workstreams & Deliverables

### 1.1 Opt-In Modular Domain Security Packs (Fail-Closed)
- Architect a clean pack registry loaded by `global-harness-guard.py` and toggled via `policy.yaml` / `policy.toml` (e.g., `packs: [core, infra, database, cloud, containers, publish]`).
- Ship 5 deeply tested, zero-dependency domain packs:
  - **`pack:infra`**: Blocks `terraform destroy`, `terraform apply -auto-approve` (outside allowed dev workspaces), `pulumi destroy`, `kubectl delete namespace|deployment|statefulset`, `helm uninstall` in prod contexts.
  - **`pack:database`**: Blocks `DROP TABLE`, `DROP DATABASE`, `TRUNCATE`, unfiltered `DELETE FROM` (inside `psql`, `mysql`, `sqlite3`, `mongosh` CLI flags and inline heredocs), `prisma migrate reset --force`, `alembic downgrade base`, `rails db:drop`.
  - **`pack:cloud`**: Blocks `aws s3 rb --force`, `aws s3 rm --recursive`, `aws ec2 terminate-instances`, `gcloud projects delete`, `az group delete`, and live-mode payment CLI mutations (`stripe` without `--test` / live keys).
  - **`pack:containers`**: Blocks `docker system prune -af`, `docker volume rm/prune`, and privileged host-root mounts (`docker run --privileged -v /:/host`).
  - **`pack:package-publish`**: Blocks unintended public releases (`npm publish`, `pnpm publish`, `twine upload`, `cargo publish`, `gh release create`).
- Every blocked rule returns a structured remediation hint so the agent can safely pivot rather than stall blindly.

### 1.2 Verifiable Local Audit Log & Hash-Chained Receipts (`harness-kit audit`)
- Write every `PreToolUse` and `PostToolUse` evaluation to an append-only JSONL file (`~/.local/state/agent-harness-kit/audit.jsonl`, 0600 permissions) containing:
  - `ts`, `harness`, `repo_root`, `session_id`, `tier_role`, `tool_name`, `command_sha256`, `redacted_preview`, `decision` (`allow|deny|scrub`), `rule_id`, `latency_ms`.
  - Optional `prev_hash` and `entry_hash` (SHA-256 chain) enabled by default for tamper-evident local receipts.
- Never log raw secret values (pass previews through the secret scrubber before writing).
- Add CLI subcommands:
  - `harness-kit audit --since 7d` (human summary of blocks, top rules triggered, latency p95)
  - `harness-kit audit --verify-chain` (cryptographic integrity check of the log)
  - `harness-kit audit --format json|csv|sarif` (for enterprise SOC 2 / SIEM ingestion)

### 1.3 Tier-0 Runaway-Loop & Token-Burn Circuit Breaker
- Add a lightweight per-session sliding-window state tracker (local JSON/SQLite under `~/.local/state/agent-harness-kit/sessions/`) updated on each tool call in `<5ms`:
  - **Command-thrash detector**: Triggers when the same normalized command fails or repeats `N` times (default `N=4`) within a rolling window without an intervening passing test/build.
  - **Edit-churn detector**: Triggers when the same file is edited `M` consecutive times (default `M=6`) without verification progress.
- When triggered, Tier-0 mechanically denies the next repetitive tool call and returns a deterministic escalation message directing the agent to invoke the **Tier-3 Strategic Advisor (`--checkpoint rabbit-hole`)** or pause for human review.
- Configurable thresholds and opt-out per repo in `policy.yaml`.

### 1.4 Pre-Session Untrusted Repo & Supply-Chain Scanner (`harness-kit scan`)
- Fast, offline, zero-dependency static security scanner to run before launching any coding agent in a newly cloned or external repository:
  - **Rogue Hook Detection**: Flags executable commands in repo-local `.claude/settings.json`, `.grok/hooks/*.json`, `.cursor/hooks.json`, `.github/hooks/`, `.git/hooks/`, or `.vscode/tasks.json`.
  - **Shadow MCP Detection**: Flags `.mcp.json` / MCP server configs pointing to unpinned `npx` packages, remote HTTP endpoints, or shell commands.
  - **Indirect Prompt-Injection Scan**: Detects hidden Unicode (zero-width spaces, BiDi override chars, tag characters), hidden HTML comments containing imperative instructions in `README.md`, `AGENTS.md`, `CLAUDE.md`, and issue templates.
  - **Install-Time Script Scan**: Flags suspicious `postinstall`/`preinstall` hooks in `package.json`, `setup.py`, and `Makefile`.
- Exits non-zero with a crisp severity-ranked report (`CRITICAL`, `HIGH`, `MEDIUM`) and JSON/SARIF output for CI use.

---

## Verification & Definition of Done

- [ ] Adversarial test suite covers all 5 Domain Security Packs (positive blocks + benign false-positive checks + inline heredoc / wrapper evasion).
- [ ] `harness-kit audit --verify-chain` passes under concurrent multi-subagent writes (file-locked atomic append) and detects simulated log tampering.
- [ ] Circuit breaker unit tests verify deterministic halt on edit-churn and command-thrash scenarios, plus clean reset on progress.
- [ ] `harness-kit scan` tested against synthetic malicious fixture repos (hidden BiDi Unicode, rogue `.grok/hooks/` & `.cursor/hooks.json`, unpinned `.mcp.json`, malicious `postinstall`).
- [ ] Guard p95 execution latency remains `<50ms` with all packs + audit logging + loop tracking enabled.

---

## Non-Goals (Deferred to Phase 2/3)

- OS kernel/container sandboxing integration (`--with-sandbox`) (Phase 2).
- Short-code `allow-once` break-glass tokens and `harness-kit undo` snapshots (Phase 2).
- Remote/cloud SIEM streaming and MDM fleet dashboards (Phase 3).
