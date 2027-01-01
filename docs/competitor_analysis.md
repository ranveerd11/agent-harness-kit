# Competitor Analysis, Market Demand & Product Strategy: `agent-harness-kit`

> **Adopted Strategic Direction (Path C)**: **The Vendor-Neutral Outer Harness & Fail-Closed Security Control Plane**.
> One fail-closed security core, one anti-context-rot 4-tier workflow, and one verifiable audit trail across every coding agent you use (Claude Code, Antigravity CLI, Grok Build, OpenAI Codex CLI, OpenCode, T3 Code, and GitHub Copilot).
>
> *Scope note (verified Dec 28, 2026)*:
> - **Grok Build (formerly Cursor)**: Following SpaceXSI's acquisition of Anysphere (Aug 2026) and official rebrand on **November 30, 2026**, Cursor is now **Grok Build** (shipping as the Grok Build Desktop App / rewritten Agents Window + Grok Build TUI). Both surfaces default to **fail-open** hooks unless `"failClosed": true` is explicitly configured (`~/.grok/hooks/*.json` for TUI `PreToolUse` and `~/.cursor/hooks.json` for Desktop App `beforeShellExecution`), making `agent-harness-kit`'s fail-closed adapter immediately high-value.
> - **Gemini CLI**: Intentionally skipped as obsolete (Antigravity CLI is its successor and is already a first-class stable target).
> - **Trendy Control Surfaces**: Prioritize graduating **T3 Code (`pingdotgg/t3code`)** from experimental to first-class stable alongside Grok Build and GitHub Copilot.

---

## 1. Executive Summary

The AI coding market has shifted from *Prompt Engineering* to **Harness Engineering** (`Agent = Model + Harness`). While mega-repos dominate workflow prompts (`everything-claude-code`, `superpowers`) and specialized tools dominate single niches (`destructive_command_guard`, `rulesync`, `provenrail`), **no single open-source project owns the intersection of fail-closed deterministic multi-harness security, anti-context-rot 4-tier orchestration, and team-ready outer-harness provisioning**.

Today, `agent-harness-kit` already possesses genuinely differentiated engineering strengths:
- A **1,161-line, zero-dependency, fail-closed `PreToolUse` security gate** (`core/scripts/global-harness-guard.py`) backed by a stateful POSIX shell preprocessor and single-pass `shlex` parser (defeating multi-line smuggling, mid-word `#` comment tricks, and `sudo`/`env`/`bash -c` wrappers).
- **Mechanical read-only subagent RBAC** (`HFY_TIER_DEPTH=1`, `HFY_TIER_ROLE=scout|advisor`) and **harness self-protection** across 5 harness roots.
- An **Asymmetric 4-Tier Execution Model** (Tier 0 mechanical -> Tier 1A/1B scouts & fresh-context review -> Tier 2 single-writer TDD builder -> Tier 3 cross-vendor `--deep` advisor) that directly combats both **runaway token costs** and **context rot**.
- A **manifest-tracked, atomic, zero-churn installer** (`install.sh`), automated machine verification (`verify-machine.sh`), and an **interactive web playground** (`site/`).

Four gaps currently cap adoption and define our Phase 0-2 roadmap:
1. **Missing key IDE/control-plane surfaces**: No native adapters yet for **Grok Build** (`~/.grok/hooks/*.json` TUI + `~/.cursor/hooks.json` Desktop App) or **GitHub Copilot** (`.github/hooks/*.json`), and **T3 Code** is still marked experimental.
2. **Code-bound policy & limited domain coverage**: Competitors like `destructive_command_guard` (DCG) ship 50+ modular security packs (Kubernetes, Terraform, Docker, SQL, cloud CLIs) and short-code allow-once overrides, while `provenrail` offers working-tree undo (`pr undo`), offline repo threat scanning (`pr scan`), and hash-chained audit receipts.
3. **Distribution & onboarding friction**: `git clone` + `./install.sh` loses to one-command package managers (`brew`, `uvx`, `pipx`) and `skills.sh` / AAIF skill registries.
4. **Unfinished parity across harnesses**: The `PostToolUse` secret scrubber (`core/scripts/post-tool-secret-scrubber.py`) is currently Antigravity-only, and there is no Tier-0 runaway-loop / token-budget circuit breaker yet.

---

## 2. Market Landscape, Demand & Macro Trends (2025-2026)

### 2.1 The "Harness Engineering" Paradigm Shift
In 2026, **Harness Engineering** became a defining discipline in AI-assisted software engineering (popularized by OpenAI's agent-first 1M+ LOC / ~1,500 PR Codex milestone, Anthropic's planner-generator-evaluator architectures, and Thoughtworks / Martin Fowler's framing of **inner harnesses** vs. **outer harnesses**).
- **Inner harness**: Shipped natively by model/IDE vendors (Claude Code, Antigravity CLI, Codex CLI, Grok Build, OpenCode).
- **Outer harness**: Custom guardrails, guides (`AGENTS.md`), deterministic sensors (linters, security gates, AST graphs), and verification loops layered *around* one or more inner harnesses by developers and engineering orgs.
- **Core rule of the era**: When an agent repeats a mistake, teams no longer write a longer prompt - they **upgrade the harness** so the failure mode becomes structurally impossible.

### 2.2 Open Standards Consolidation (Linux Foundation AAIF)
Standards fragmentation is consolidating under the **Linux Foundation's Agentic AI Foundation (AAIF)**, which now governs:
- **MCP (Model Context Protocol)** for tool/data connectivity.
- **`AGENTS.md`** as the universal repository-level guide ("README for coding agents").
- **Agent Skills (`SKILL.md` / `agentskills.io`)** as the portable unit of workflow expertise, distributed via registries like **`skills.sh`**.

### 2.3 Five Acute Pain Points Driving Market Demand

| Pain Point | Market Reality & Evidence (2026) | How `agent-harness-kit` Maps Today |
|---|---|---|
| **1. Runaway Tokenomics ("The Harness Tax")** | Iterative agent loops replay growing transcripts every turn. Benchmarks show the same model can cost **up to 5x more** depending on the harness. Individual dev bills frequently hit **$200-$2,000/month**, with stuck retry loops burning budgets silently. | **Partial**: Tier-0 (0-token) + Tier-1A (<45-line digests) + `context-mode` reduce burn, but there is no active loop/budget circuit breaker yet. |
| **2. Context Rot** | Even with 1M-token windows, long sessions suffer attention dilution, ignored early constraints, and architectural drift. | **Strong**: Fresh-context Tier-1B reviewers and zero-transcript Tier-3 advisor checkpoints (`plan`, `rabbit-hole`, `diff`) directly solve this. |
| **3. Multi-Harness Fragmentation** | Teams mix Grok Build (Desktop App + TUI), Claude Code / Antigravity / Codex / OpenCode (terminal), T3 Code (control surface), and Copilot (PR/CI). Configs, rules, MCPs, and safety hooks drift constantly. | **Strong foundation, incomplete coverage**: Covers 5 harnesses, but lacks Grok Build and Copilot, and T3 Code needs graduation from experimental. |
| **4. Excessive Agency & Security Incidents** | Real-world incidents (wiped databases, secret exfiltration via indirect prompt injection in READMEs/issues, Shadow MCP servers, malicious repo hooks) have pushed CISOs to mandate deterministic DevSecOps controls. | **Very Strong**: Fail-closed `PreToolUse` + parser-evasion defense + secret-path blocking + harness self-protection + RBAC. |
| **5. Team Sync & Enterprise Auditability** | "It worked on my agent" silos, PR reviewer fatigue, and SOC 2 compliance gaps (most orgs deploy agents without runtime audit logs or policy-as-code). | **Weak**: Built primarily as a solo/power-user machine kit; lacks centralized team policies and verifiable audit logs. |

---

## 3. Competitive Landscape Deep Dive

The market splits into **five distinct segments**:

### Segment A: Mega-Scale Workflow & Harness Kits (Attention Leaders)
- **`affaan-m/everything-claude-code` (ECC)** (~285k-316k+ stars): Massive catalog of skills, hooks, commands, and MCPs across Claude Code, Cursor, Codex, and OpenCode; includes token-budget settings (`MAX_THINKING_TOKENS`, auto-compaction). Bloated and not fail-closed security-first.
- **`obra/superpowers`** (~150k-235k+ stars): Opinionated engineering workflow (Brainstorm -> Plan -> Git Worktree -> Strict TDD -> Two-Stage Subagent Review) across 6+ agents. Prompt/methodology layer only; no deterministic `PreToolUse` enforcement, secret scrubbing, or subagent RBAC.
- **`opensoft/oh-my-opencode` (OMO) / `oh-my-openagent`** (~37k+ stars): Multi-agent orchestration (Sisyphus) and multi-model routing tailored primarily to OpenCode.
- **`trailofbits/claude-code-config`** (~2.1k+ stars): Security-firm baseline with interactive `/trailofbits:config`, focused mainly on Claude Code.
- **GitHub Spec Kit & BMAD Method**: Spec-driven templates and virtual Agile personas; zero runtime security boundary.

### Segment B: Deterministic Security Hooks & Runtime Supervisors (Direct Tier-0 Competitors)
- **`Dicklesworthstone/destructive_command_guard` (DCG)**: Rust CLI with sub-millisecond SIMD quick-rejects, **50+ modular security packs** (K8s, Docker, Terraform, SQL, cloud CLIs), heredoc/inline-script scanning, and **short-code allow-once** bypasses. Engineered as **fail-open** on timeout/error (a critical security contrast with `agent-harness-kit`'s strict fail-closed posture).
- **`provenrail` (`pr`)**: Working-tree checkpoints & `pr undo` (including untracked files), cross-agent adapters, remote mobile approvals, offline static repo audit (`pr scan`), and **hash-chained verifiable audit receipts**.
- **`dwarvesf/claude-guardrails`, `atompilot/claude-code-security-hooks`, `slavaspitsyn/claude-code-security-hooks`, `roboticforce/agent-guardrails`, `UmutBecan/agent-policy`**: Single-harness kits introducing useful patterns like `curl | bash` blocking, prompt-injection detection, canary files, and declarative `allow/ask/deny` policy tiers.

### Segment C: Native OS Sandboxes & Platform Hooks
- **Anthropic `@anthropic-ai/sandbox-runtime` (`srt`)**: OS-level sandboxing (`sandbox-exec` / `bubblewrap`) + proxy network filtering without heavy containers.
- **Native IDE/CLI Hooks**: Grok Build (`~/.grok/hooks/*.json` TUI `PreToolUse` and `~/.cursor/hooks.json` Desktop App `beforeShellExecution`, both fail-open by default unless `"failClosed": true`), GitHub Copilot (`.github/hooks/*.json`), OpenAI Codex (`sandbox_mode`), OpenCode plugins, Antigravity hooks.
- **Insight**: OS sandboxes and deterministic intent hooks are complementary. An OS sandbox still permits `git push --force`, `git reset --hard`, `terraform destroy`, or committing secrets inside the workspace.

### Segment D: Cross-Agent Config & Rule Sync Utilities
- **`dyoshikawa/rulesync`** (npm / Homebrew) and **`intellectronica/ruler`** (TOML): Single source of truth for syncing rules, MCPs, and skills across tools, with `import` of existing setups and `.gitignore` management.

### Segment E: Commercial & Enterprise Agent Security / MCP Gateways
- **Snyk (acquired Invariant Labs -> Snyk Agent Scan)**: Scanning MCP servers, skills, and tool descriptions for tool poisoning / rug pulls, plus runtime trajectory tracing.
- **GitGuardian (`ggshield` AI hooks + MCP server)**: Enterprise secret detection wired into agent loops.
- **Lasso Security (OSS MCP Gateway) & Mintive (MintMCP)**: Centralized enterprise MCP registries, per-tool RBAC, schema pinning, and SOC 2 audit trails.

---

## 4. Head-to-Head Capability Comparison Matrix

| Capability | `agent-harness-kit` | `everything-claude-code` | `superpowers` | `dcg` (Rust) | `provenrail` | `rulesync` / `ruler` | `trailofbits` |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **Fail-Closed `PreToolUse` Gate** | **Yes (Core)** | Partial | No | No (Fail-Open) | Yes | No | Partial |
| **POSIX Shell Evasion Parser** | **Yes (Stateful)** | Basic | No | Yes (SIMD/AST) | Partial | No | Basic |
| **Domain Infra Packs (K8s/TF/DB)** | Planned (P1) | Partial | No | **50+ Packs** | Partial | No | Partial |
| **Secret-Path + Output Scrubber** | **Yes** *(expanding P0)* | Partial | No | No | Partial | No | Yes |
| **Subagent Read-Only RBAC** | **Yes (Mechanical)** | No | No | No | No | No | No |
| **Harness Self-Protection** | **Yes (5+ Roots)** | No | No | No | Partial | No | Partial |
| **Working-Tree Undo / Snapshots** | Planned (P2) | No | Worktrees | No | **Yes (`pr undo`)** | No | No |
| **Verifiable Audit Receipts / Logs** | Planned (P1) | No | No | No | **Yes (Hash-chain)** | No | No |
| **Untrusted Repo / Injection Scan** | Planned (P1) | Partial | No | No | **Yes (`pr scan`)** | No | Partial |
| **4-Tier Model / Cross-Vendor Dispatch** | **Yes** | Partial | Single-vendor | No | No | No | No |
| **Declarative User Policy (`YAML`)** | Planned (P0) | JSON | Markdown | TOML/Packs | YAML | TOML/JSON | JSON |
| **Grok Build / Copilot / T3 Code Support** | **Expanding (P0)** | Grok Build/Codex/OC | Multi | Multi | Multi | All 10+ | Claude only |
| **Zero-Dependency Local Runtime** | **Yes (Py3.9+/Bash)** | Node/Mixed | Skills | Binary (Rust) | Python | Node/TS | Mixed |
| **One-Command Pkg Mgr (`brew`/`uvx`)** | Planned (P0) | Yes | Plugin | **Yes** | **Yes** | **Yes** | Plugin |
| **Interactive Web Playground / Lab** | **Yes (`site/`)** | No | No | No | No | No | No |

---

## 5. Adopted Strategic Direction & Roadmap Phases

We are executing **Path C: The Vendor-Neutral Outer Harness & Fail-Closed Security Control Plane**.
- Composable with workflow kits like `superpowers` or `Spec Kit` rather than competing on raw prompt volume.
- Strictly **fail-closed**, **zero-runtime-dependency** at the core, and **vendor-neutral** across both terminal harnesses and modern IDE/control-plane surfaces.

### Execution Sprints (Detailed Sources of Truth)
- **Phase 0 (Weeks 1-4)**: [Phase 0 Sprint - Reach, Parity & Policy Foundation](sprints/phase-0-reach-and-foundation.md)
  - Grok Build (TUI + Desktop App) & GitHub Copilot adapters + T3 Code graduation from experimental to stable (skipping obsolete Gemini CLI).
  - Cross-harness `PostToolUse` secret scrubber parity.
  - `uvx`/`pipx`/`brew` CLI distribution + AAIF `skills.sh` publishing.
  - Declarative `policy.yaml` (strictly monotonic repo overrides) + `curl | sh` blocking.
- **Phase 1 (Months 1-3)**: [Phase 1 Sprint - Security Moat, Auditability & Cost Control](sprints/phase-1-security-moat-and-observability.md)
  - Opt-in fail-closed Domain Security Packs (Infra, DB, Cloud, Containers, Package Publish).
  - Verifiable local hash-chained audit log & `harness-kit audit` CLI.
  - Tier-0 runaway-loop & token-burn circuit breaker.
  - Pre-session untrusted repo & indirect prompt-injection scanner (`harness-kit scan`).
- **Phase 2 (Months 3-6)**: [Phase 2 Sprint - Category Leadership, Sandboxing & Team Scale](sprints/phase-2-category-leadership-and-team-scale.md)
  - First-class OS sandbox integration (`--with-sandbox` via `sandbox-runtime` / `sandbox-exec` / `bubblewrap`).
  - Time-boxed short-code `allow-once` break-glass UX.
  - Lightweight working-tree checkpoints & `harness-kit undo`.
  - Team policy bundles (`harness-kit sync`) & CI drift GitHub Action.
  - Public launch of `site/` ("Try to Break Our Guard") + reproducible 50-case adversarial benchmark.
- **Phase 3 (Months 6+, Optional Open-Core)**: Enterprise control plane (fleet posture dashboard, signed MDM/GitOps policy push, SIEM export, token telemetry, SOC 2 evidence packs) while keeping the core kit Apache-2.0 open-source forever.
