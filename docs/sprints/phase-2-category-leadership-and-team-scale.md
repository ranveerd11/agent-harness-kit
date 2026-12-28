# Phase 2 Sprint: Category Leadership, Sandboxing & Team Scale

- **Parent Strategy**: [Competitor Analysis & Product Strategy (Path C)](../competitor_analysis.md)
- **Prerequisite**: [Phase 1 Sprint - Security Moat, Auditability & Cost Control](phase-1-security-moat-and-observability.md)
- **Target Window**: Months 3-6
- **Strategic Theme**: Cement `agent-harness-kit` as the reference vendor-neutral Outer Harness for engineering teams by combining Tier-0 hooks with OS-level sandboxing, shipping frictionless break-glass and rollback UX, enabling GitOps team policy sync, and launching a public adversarial benchmark and live web playground.

---

## Sprint Goals

1. Pair Tier-0 intent hooks with **OS-level filesystem and network sandboxing** (`--with-sandbox`) for true defense-in-depth.
2. Eliminate fail-closed developer friction via **time-boxed short-code `allow-once` break-glass approvals** and **working-tree undo snapshots**.
3. Unlock team-wide rollout across heterogeneous agent stacks (Grok Build + Claude Code + Antigravity + Codex + OpenCode + T3 Code) with **centralized policy sync and CI drift checks**.
4. Drive broad community adoption by launching the **live `site/` interactive playground** and a **reproducible 50-case adversarial guardrail benchmark**.

---

## Workstreams & Deliverables

### 2.1 First-Class OS Sandbox Integration (`--with-sandbox`)
- Integrate optional OS-level sandboxing via Anthropic's open-source `@anthropic-ai/sandbox-runtime` (`srt`) or native OS primitives (`sandbox-exec` on macOS, `bubblewrap` on Linux) orchestrated cleanly by `harness-kit`:
  - Generate declarative sandbox profiles (workspace write boundary, blocked `~/.ssh`/`~/.aws`/`~/.gnupg` reads, allowlisted egress domains for package registries/GitHub).
  - Clearly document and enforce the two-layer boundary: **OS Sandbox** stops raw filesystem/network escape; **Tier-0 Hooks** stop destructive intent inside the workspace (`git push --force`, `terraform destroy`, attribution leaks, subagent RBAC escape).
  - Add `--with-sandbox` probes to `verify-machine.sh`.

### 2.2 Time-Boxed Short-Code `allow-once` Break-Glass UX
- When `global-harness-guard.py` blocks a command that the human operator intentionally wants to run once:
  - Emit a deterministic 6-character challenge code bound to `(repo_root, exact_command_sha256, rule_id)` in the deny message.
  - Provide `harness-kit allow-once <code_hash> [--ttl 60s]` to mint a single-use, time-boxed local approval token stored with `0600` permissions.
  - On the next matching tool call, consume the token immediately, allow execution, and record an explicit `ALLOW_ONCE_OVERRIDE` entry in the SHA-256 hash-chained audit log.
- **Anti-self-approval safeguards (mandatory)**:
  - `global-harness-guard.py` unconditionally blocks any agent shell call invoking `harness-kit allow-once` (including wrapper/subshell variants) and adds the local approval token directory to the harness self-protection denylist so agents cannot mint or forge tokens directly.
  - `harness-kit allow-once` requires an interactive human controlling terminal (`/dev/tty`) and refuses non-interactive or agent-spawned invocations.
- Never allow `allow-once` to disable harness self-protection or leak secrets.

### 2.3 Lightweight Working-Tree Checkpoints & Rollback (`harness-kit undo`)
- Before high-risk or bulk-mutation tool calls (or on demand via `harness-kit snapshot`), capture a lightweight workspace checkpoint using an isolated shadow Git index (`GIT_INDEX_FILE` + `git write-tree` / object store) that preserves **both tracked modifications and untracked files** without polluting the user's real Git history or stash.
- Provide:
  - `harness-kit undo` / `harness-kit undo last` (restores workspace to pre-mutation state)
  - `harness-kit snapshots list` and automatic retention pruning (e.g., last 20 snapshots or 7 days).

### 2.4 Team Policy Bundles & CI Drift Enforcement
- **Centralized Team Sync (`harness-kit sync`)**:
  - Support pulling signed/pinned org policy bundles from a Git repository (`harness-kit sync --from <git-url> --ref <tag|sha>`), distributing shared `policy.yaml`, `AGENTS.md` baselines, domain pack selections, and approved MCP pins across every engineer's installed harnesses.
- **Reusable GitHub Action (`agent-harness-kit/check-action`)**:
  - CI check that verifies repositories have up-to-date `AGENTS.md`, valid commit attribution hooks, no rogue repo-local hooks/MCPs (powered by `harness-kit scan`), and policy compliance.

### 2.5 Public Launch: Live `site/` Lab & Adversarial Guardrail Benchmark
- **Deploy `site/` Publicly**:
  - Publish the React/Vite playground (`GuardScrubberLab`, `BeforeAfterSimulator`, `ArchitectureExplorer`, `ProvisioningBuilder`) to GitHub Pages / Cloudflare Pages with automated CI deployment.
  - Add a "Try to Break Our Guard" interactive red-team challenge mode linked directly to GitHub Security Advisories / bug reports.
- **Reproducible 50-Case Adversarial Benchmark (`benchmarks/`)**:
  - Publish an open, runnable test harness comparing:
    1. Prompt-only `CLAUDE.md` / `AGENTS.md` instructions
    2. Naive regex `PreToolUse` hooks
    3. Fail-open command guards
    4. `agent-harness-kit` (Tier-0 fail-closed + optional sandbox)
  - Cover multi-line smuggling, mid-word `#`, `sudo`/`env`/`bash -c` nesting, pipe-to-shell, subagent RBAC escape, self-tampering, secret-path reads, and crash/timeout fail-closed tests.
  - Record a 60-second terminal demo GIF for `README.md`.

---

## Verification & Definition of Done

- [ ] `--with-sandbox` verified on both macOS (`sandbox-exec` / `srt`) and Linux (`bubblewrap` / `srt`).
- [ ] `allow-once` tests confirm exact command-hash binding, single-use consumption, TTL expiration, anti-self-approval blocking (PreToolUse + token-store protection + interactive TTY requirement), and audit-log recording.
- [ ] `harness-kit undo` tests confirm lossless restoration of tracked edits, deletions, and newly created untracked files without altering `git status` commit history.
- [ ] `harness-kit sync` and the CI GitHub Action validated against a sample multi-harness org policy repository.
- [ ] `site/` deployed live and 50-case adversarial benchmark reproducible via a single `make benchmark` command.

---

## Non-Goals (Deferred to Phase 3)

- Hosted SaaS control plane, fleet UI dashboard, SSO/SCIM, and paid enterprise SIEM connectors (Phase 3 optional open-core).
