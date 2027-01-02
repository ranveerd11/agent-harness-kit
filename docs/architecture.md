# Architecture: ShearPin Asymmetric 4-Tier Engineering Harness

**ShearPin** (`shearpin`, formerly `agent-harness-kit`) separates **shared engineering guardrails** (`core/`) from **thin per-harness adapters** (`targets/`), so a single tested security core protects every coding agent you run.

## Repository Layout

```text
shearpin/
├── .claude-plugin/   # Native Claude Code plugin & marketplace manifests
├── hooks/            # ${CLAUDE_PLUGIN_ROOT} fail-closed Claude Code plugin hooks
├── core/
│   ├── harness/      # Attribution regexes + per-harness models.*.env templates
│   ├── rules/        # Portable coding standards & OSS contributor rules
│   ├── scripts/      # Multi-protocol guard, Sprint 1-2 modules, push gate, pytest suite
│   ├── skills/       # 6 default core security & harness SKILL.md modules
│   ├── optional-skills/ # 13 opt-in role/persona workflow skills (--with-workflow-skills)
│   └── templates/    # Universal AGENTS.md / CLAUDE.md / GEMINI.md + setup-project.sh
├── packages/
│   ├── fail-closed-agent-guard/ # AAIF / skills.sh portable bundle
│   └── npm/shearpin/            # Zero-dep pinned SHA-256 npx launcher
├── packaging/homebrew/          # Homebrew Formula/shearpin.rb
├── targets/
│   ├── claude-code/  # CLAUDE.md, settings.base.json, agents/, tier-dispatch.sh
│   ├── antigravity/  # AGENTS.md, hooks.json, agents/, review bridges, tier-dispatch.sh
│   ├── codex/        # AGENTS.md, config.managed.toml, hooks.json, tier-dispatch.sh
│   ├── opencode/     # AGENTS.md, opencode.base.json, plugins/global-harness-guard.ts, tier-dispatch.sh
│   ├── grok-build/   # AGENTS.md, hooks.tui.json, hooks.desktop.json
│   ├── copilot/      # AGENTS.md, hooks.json
│   └── t3code/       # Control-plane bridge (AGENTS.md, t3code-harness.json, t3code-bridge.sh)
├── site/             # Interactive React/Vite playground & differential golden suite
├── install.sh        # Manifest-tracked, atomic, zero-churn cross-platform installer
├── verify-machine.sh # Deterministic machine health & fail-closed probe runner
└── versions.lock     # Pinned MCP/tooling versions
```

## The 4-Tier Execution Model

| Tier | Responsibility | Execution Constraint |
|---|---|---|
| **Tier 0 (Mechanical, 0 tokens)** | Pre-tool safety guard, secret-path protection, Git `commit-msg` hook, pre-push receipt gate, AST code graph (`openqodex`), FTS5 sandbox (`context-mode`) | Deterministic, fail-closed |
| **Tier 1A (Scout Swarm)** | Parallel read-only codebase discovery returning `<45 line` digests | `HFY_TIER_DEPTH=1`, `HFY_TIER_ROLE=scout` (read-only allowlist) |
| **Tier 1B (Review Bridges)** | Fresh-context security/AST and visual review | Isolated read-only context |
| **Tier 2 (Lead Builder)** | Focused Red-Green-Refactor TDD implementation | Single writer per file area |
| **Tier 3 (Strategic Advisor)** | Zero-transcript audits at 3 checkpoints (`plan`, `rabbit-hole`, `diff`) + `--deep` cross-vendor escalation | `HFY_TIER_DEPTH=1`, `HFY_TIER_ROLE=advisor` (read-only allowlist) |

## Control Surface vs. Harness Layer

Modern setups separate three layers:
1. **Models**: Underlying LLMs (Claude, GPT/Codex, Gemini, local/open-weight models).
2. **Harnesses**: Local execution CLIs that manage tool loops, hooks, and sandboxes (Claude Code, Antigravity, Codex CLI, OpenCode).
3. **Control Surfaces**: Orchestration UIs such as **T3 Code** (`pingdotgg/t3code`) that drive your locally authenticated CLIs. `agent-harness-kit` enforces safety inside each harness layer and provides a lightweight read-only bridge + portable `AGENTS.md` conventions for T3 Code.
