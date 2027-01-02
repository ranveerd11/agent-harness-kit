# Competitor Analysis, Market Demand & Product Strategy

> **Adopted Strategic Direction (Path C)**: **The Vendor-Neutral Runtime Firewall, OS Sandbox & Tamper-Evident Audit Plane for Every AI Coding Agent**.
> One fail-closed security core, one anti-context-rot 4-tier workflow, and one verifiable audit trail across every coding agent you use (Claude Code, Antigravity CLI, Grok Build, OpenAI Codex CLI, OpenCode, T3 Code, GitHub Copilot, and expanding to Windsurf, Cline/Roo Code, and Zed).
>
> *Last updated: January 1, 2027 - reflects completion of Phases 0-2, live 2026-2027 market & M&A intelligence, the `ShearPin` (`shearpin`) rebrand decision, and the Phase 3-6 roadmap (including Option 2: single static Rust binary).*

---

## 1. Executive Summary

Phases 0, 1, and 2 shipped the complete local defense-in-depth foundation across 7 harnesses: a 3,417-LOC stateful POSIX fail-closed guard (`global-harness-guard.py`), 5 opt-in Domain Security Packs, SHA-256 hash-chained local audit receipts (`audit`), a 0-token runaway-loop circuit breaker, an offline untrusted-repo scanner (`scan`), OS sandboxing (`sandbox-exec` / `bwrap` / `srt`), nonce-HMAC interactive TTY `allow-once`, shadow-Git working-tree `undo`, pinned-SHA team policy `sync`, a reusable CI GitHub Action (`check-action`), a 50-case adversarial benchmark (`50/50`), and a React/Vite interactive playground (`site/`).

Live competitive research as of January 2027 revealed **five strategic forces** that now shape Phases 3 through 6:

1. **Critical Distribution & Name Collision Blocker**: `agent-harness-kit` and `agent-harness-kit-cli` are already taken on PyPI, and `@cardor/agent-harness-kit` exists on npm. To remove install collisions and unlock viral one-command distribution (`uvx`, `pipx`, `brew`, `npx`, `cargo`, `/plugin install`), we are rebranding distribution and CLI to **`ShearPin` (`shearpin`)** - verified 100% uncontested across PyPI, npm, crates.io, Homebrew, and GitHub.
2. **2026 Enterprise Validation (Major M&A & Mega-Rounds)**: The enterprise market decisively validated agent runtime security, MCP governance, and compliance evidence:
   - **Palo Alto Networks acquired Koi Security** (Apr 2026; previously raised \$48M) for agentic endpoint & MCP supply-chain security.
   - **Vanta acquired Pillar Security** (Nov 2026; ~\$150M) for AI agent guardrails + automated compliance evidence.
   - **Mint Security / MintMCP** raised **\$35M** (Dec 2026; Accel, Dell) for enterprise MCP gateways (SSO, RBAC, audit).
   - **GitGuardian** raised **\$50M Series C** (Feb 2026; \$106M total) pivoting into Non-Human Identity (NHI) & AI agent credential governance.
   - **Daytona** raised **\$60M Series B at a \$1B valuation** (~25x revenue jump) for agent sandboxes.
3. **Native Platform Encroachment vs. Cross-Vendor Reality**: Anthropic (Claude Code Managed Settings, 30+ hooks, Seatbelt/bwrap) and Microsoft (Agent 365, Entra Agent ID, Purview DLP) shipped strong native controls in 2026, but strictly inside single-vendor silos. Real engineering orgs run mixed agent stacks simultaneously - preserving a durable cross-vendor outer-harness wedge.
4. **Latency & Daily Developer Value Matter as Much as Security**: Measured locally, our Python guard takes `46.1ms` median cold-start vs `<2ms` for Rust-based `dcg`. Meanwhile, `Dippy` proved that **safe read-only auto-approve** turns security hooks from friction into daily speed, and `rtk` / `context-mode` (43K-45K stars, 1.4M npm downloads) proved developers love visible ROI telemetry (`stats`/`gain`).
5. **Composability Over Prompt Bloat**: `obra/superpowers` (~346K stars) and `affaan-m/everything-claude-code` (~316K-333K stars) dominate workflow prompt kits via native plugin marketplaces. We win by being **explicitly composable with them** and pruning unrelated persona skills from our default security core.

---

## 2. Competitive Landscape Snapshot (Jan 2027)

### Segment A: Viral Workflow & Meta-Harness Kits (Complementary Partners, Not Direct Rivals)
- **`obra/superpowers`** (~346K+ stars): Viral via native `/plugin install superpowers@claude-plugins-official` and zero-config `SessionStart` TDD/planning discipline. Zero deterministic runtime security boundary.
- **`affaan-m/everything-claude-code` (ECC)** (~316K-333K+ stars): Massive skills/hooks/instincts catalog + companion `AgentShield` Rust scanner.
- **`deepseek-ai/deepseek-harness`** (~304K stars), **`NousResearch/hermes-agent`** (~279K stars), **`anomalyco/opencode`** (~208K stars), **`pingdotgg/t3code`** (~115K-120K stars), **`ruvnet/claude-flow` (Ruflo)** (~75K-84K stars), **`code-yeongyu/oh-my-opencode`** (~37K stars), **`open-gsd/gsd-core`** (~13K stars).

### Segment B: Deterministic Command Guards & Permission Firewalls (Direct Tier-0 Rivals)
- **`Dicklesworthstone/destructive_command_guard` (`dcg`)** (~6.5K stars): Single static Rust binary, `<10us` SIMD quick-reject, **50+ modular security packs**, heredoc/AST scanning. **Fail-open** by design; lacks OS sandbox, audit hash-chain, repo scanner, undo, and subagent RBAC.
- **`ldayton/Dippy`**: AST-based permission firewall solving **permission fatigue** by auto-approving proven-safe read-only bash commands.
- **`vaporif/parry-guard`**: Local Rust/ONNX prompt-injection scanner inspecting tool outputs and MCP metadata.
- **`pofky/provenrail`** (early): Working-tree `undo`, offline `scan`, hash-chained receipts.

### Segment C: Local OS & MicroVM Agent Sandboxes
- **`nolabs-ai/nono`** (~3.1K+ stars, Luke Hinds / Sigstore co-founder): Rust kernel-enforced sandbox (**Linux Landlock** + macOS Seatbelt) + **"Credential Amnesia"** (ephemeral SPIFFE/JWT phantom credentials) + `nono cloud` commercial control plane.
- **`eugene1g/agent-safehouse`** (~2.15K+ stars): Minimal macOS `sandbox-exec` wrapper restricting agents to the active Git repo.
- **`strongdm/leash`**: Container/syscall/MCP interception with **Amazon Cedar** policies and a live local **Control UI (`--open`)**.
- **Docker Sandboxes** (local microVM isolation), **E2B** (Apache-2.0 Firecracker + Cloud/BYOC), **Daytona** (\$1B valuation, closed-source production).

### Segment D: Agent Supply-Chain & MCP Security Scanners
- **`cisco-ai-defense/skill-scanner`** (~3K stars): Audits `SKILL.md` bundles via YAML + YARA-X + AST dataflow.
- **`cisco-ai-defense/mcp-scanner`** (~1.1K stars) & **Snyk Agent Scan (ex-Invariant Labs)**: Detects MCP tool poisoning, rug pulls, and prompt injection.

### Segment E: Token/Context Optimizers & Config Sync
- **`mksglu/context-mode`** (~43K-45K stars, 1.4M npm downloads): 98-99% context reduction via sandboxed execution + SQLite FTS5 across 11+ platforms.
- **`rtk-ai/rtk` (Rust Token Killer)** (tens of thousands of stars): Single Rust CLI proxy compressing shell output 60-90% with `rtk gain` savings telemetry.
- **`dyoshikawa/rulesync`** (~1K+ stars): Single-source rule/skill/MCP sync across 27+ assistants.

### Segment F: Commercial Enterprise Platforms & Native Governance
- **Koi Security -> Palo Alto Networks**, **Pillar Security -> Vanta**, **MintMCP (\$35M)**, **GitGuardian (\$50M Series C)**, plus single-vendor native enterprise controls from **Anthropic (Claude Code Managed Settings)** and **Microsoft (Agent 365 / Entra Agent ID / Purview)**.

---

## 3. Head-to-Head Capability Matrix (Shipped vs. Planned)

| Capability | `ShearPin` / `agent-harness-kit` | `dcg` (Rust) | `nono` (Rust) | `strongdm/leash` | `Dippy` | `cisco skill/mcp-scan` | `superpowers` |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **Fail-Closed `PreToolUse` Gate** | **Shipped (P0)** | Fail-Open | Kernel-only | Cedar | Yes | No | No |
| **Sub-2ms Static Rust Binary** | **Phase 4 (Opt 2)** | **Yes** | **Yes** | Proxy | Fast | Offline | N/A |
| **Domain Security Packs** | **5 Shipped -> 25+ (P4)** | **50+ Packs** | N/A | Cedar | Read-only | YARA | No |
| **Safe Read-Only Auto-Approve** | **Phase 4** | No | No | Policy | **Yes** | No | No |
| **OS Sandbox (`Seatbelt`/`bwrap`/`Landlock`)** | **Shipped (P2) + Landlock (P5)** | No | **Yes** | Container | No | No | No |
| **Credential Amnesia Egress Proxy** | **Phase 5** | No | **Yes** | **Yes** | No | No | No |
| **Runtime MCP Schema Pinning & RBAC** | **Phase 5** | No | No | **Yes** | No | **Yes** | No |
| **Working-Tree `undo` & `allow-once`** | **Shipped (P2)** | `allow-once` | No | UI | No | No | Worktrees |
| **Hash-Chained Audit + Loop Breaker** | **Shipped (P1)** | No | Cloud | **Yes** | No | No | No |
| **Subagent RBAC + Self-Protection** | **Shipped (P0-P1)** | No | Process | No | No | No | No |
| **Local UI & ROI `stats` Dashboard** | **Phase 5** | No | Cloud UI | **Yes** | No | No | No |
| **Native Windows / PowerShell** | **Phase 5** | **Yes** | POSIX | Docker | POSIX | **Yes** | **Yes** |
| **SOC 2 / Vanta / Drata Evidence Packs** | **Phase 6** | No | Cloud | Enterprise | No | No | No |

---

## 4. Adopted Roadmap (Completed & Upcoming Sprints)

### Completed Foundation (Phases 0-3)
- **Phase 0 (Completed)**: [Phase 0 Sprint - Reach, Parity & Policy Foundation](sprints/phase-0-reach-and-foundation.md)
- **Phase 1 (Completed)**: [Phase 1 Sprint - Security Moat, Auditability & Cost Control](sprints/phase-1-security-moat-and-observability.md)
- **Phase 2 (Completed)**: [Phase 2 Sprint - Category Leadership, Sandboxing & Team Scale](sprints/phase-2-category-leadership-and-team-scale.md)
- **Phase 3 (Completed - `v0.3.0`)**: [Phase 3 Sprint - Rebrand, Distribution Unblock & Surface Alignment](sprints/phase-3-rebrand-distribution-and-surface-alignment.md)
  - Rebranded package, CLI, GitHub repo (`ranveerd11/shearpin`), and showcase `site/` to `ShearPin` (`shearpin`), wired OIDC PyPI/npm/GitHub Release/Homebrew (`ranveerd11/homebrew-tap`) publishing, shipped native `.claude-plugin/` + pinned SHA-256 `npx` wrapper, tightened default install to 6 core security skills + 13 opt-in `--with-workflow-skills`, and brought `site/` to full Sprint 1-2 parity.

### Active Growth & Category-Ownership Roadmap (Phases 4-6)
- **Phase 4 (Weeks 3-6 - Option 2 Rust Core & UX Unlock)**: [Phase 4 Sprint - Rust Sub-2ms Core, Safe Auto-Approve & 25+ Declarative Packs](sprints/phase-4-rust-engine-auto-approve-and-packs.md)
  - Single static Rust binary (`<2ms` p95 via `cargo-dist`/`maturin`), opt-in AST-verified safe read-only auto-approve, 25+ declarative Domain Security Packs, and single-source-of-truth build deduplication.
- **Phase 5 (Weeks 7-12 - Enterprise MCP Wedge, UI & Cross-Platform)**: [Phase 5 Sprint - Runtime MCP Firewall, Local UI/Stats, Landlock & Windows Native](sprints/phase-5-mcp-firewall-visibility-and-cross-platform.md)
  - Runtime MCP schema pinning (rug-pull detection) + tool RBAC + skill scanner, `shearpin stats` & localhost `shearpin ui`, Linux Landlock + credential-amnesia proxy, and native Windows/PowerShell + Windsurf/Cline/Zed adapters.
- **Phase 6 (Months 4-6 - Launch, Compliance & Open-Core Scale)**: [Phase 6 Sprint - Public Launch, Compliance Evidence & Open-Core Control Plane](sprints/phase-6-launch-compliance-and-enterprise-control-plane.md)
  - SOC 2 / ISO 27001 / Vanta / Drata compliance evidence exports, Show HN + adversarial benchmark + red-team launch, and open-core Fleet Posture Control Plane (MDM signed policy push, remote Slack/mobile approvals, SIEM streaming) while keeping the local CLI Apache-2.0 forever.
