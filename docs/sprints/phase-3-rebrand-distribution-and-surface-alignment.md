# Phase 3 Sprint: Rebrand, Distribution Unblock & Surface Alignment

- **Parent Strategy**: [Competitor Analysis & Product Strategy](../competitor_analysis.md)
- **Tracking Issue**: [#18](https://github.com/ranveerd11/agent-harness-kit/issues/18) (Workstreams: #14, #15, #16, #17)
- **Prerequisite**: [Phase 2 Sprint - Category Leadership, Sandboxing & Team Scale](phase-2-category-leadership-and-team-scale.md) (Completed)
- **Target Window**: Weeks 1-2 (P0 Pre-Launch Unblock)
- **Strategic Theme**: Eliminate the PyPI/npm package name collision with a crisp, uncontested brand (`ShearPin` / `shearpin`), ship zero-friction native distribution channels (PyPI, Homebrew, `npx`, Claude Code plugin marketplace, `skills.sh`), tighten core product identity, and align `site/` and docs with all shipped Sprint 1-2 capabilities.

---

## Brand Decision (Verified Uncontested - Jan 1, 2027)

- **Selected Brand & CLI**: **`ShearPin`** (`shearpin`)
  - **Metaphor**: A mechanical shear pin is a deterministic fail-safe component engineered to snap shut *before* overload destroys the machine - an exact match for a fail-closed Tier-0 agent guardrail.
  - **Registry Availability Verified (All HTTP 404 / Free)**:
    - PyPI: `shearpin` (free)
    - npm: `shearpin` (free)
    - crates.io: `shearpin` (free)
    - Homebrew core: `shearpin` (free)
    - GitHub & Web: zero competing AI agent, CLI, or security tools
  - **Verified Backup Names** (also 404 across PyPI, npm, crates.io, Homebrew, and 0 GitHub hits): `guardbolt`, `cordonkit`.
  - **Transition Compatibility**: Retain `harness-kit` as a deprecated alias shim through `v0.x` so existing local installs never break on upgrade.

---

## Sprint Goals

1. Resolve the `agent-harness-kit` PyPI/npm name collision by rebranding package distribution and CLI to `shearpin` and publishing verified `v0.3.0` artifacts across PyPI, GitHub Releases, and Homebrew.
2. Unlock zero-friction native installs via a Claude Code plugin manifest (`.claude-plugin/plugin.json`), a thin `npx shearpin` launcher, and an updated AAIF skill on `skills.sh`.
3. Sharpen product identity by separating the 20 optional persona workflow skills (e.g., `quantum-computing-expert`, `ux-research-investigator`) out of the default security core install.
4. Bring `site/` and `docs/` into 100% parity with shipped Sprint 1 and Sprint 2 features before public launch.

---

## Workstreams & Deliverables

### 3.1 Brand Migration & Automated Release Publishing (`v0.3.0`)
- Update `pyproject.toml` package metadata to `name = "shearpin"`, exposing `shearpin` as the primary console script (keeping `harness-kit` as a backward-compatible alias).
- Reserve the `shearpin` crate name on crates.io (placeholder `0.0.1` or ready for Phase 4 workspace) and create the dedicated Homebrew tap repo (`ranveerd11/homebrew-tap` with `Formula/shearpin.rb`).
- Upgrade `.github/workflows/release.yml` from build-only smoke test to full automated publishing on `v*` tags:
  - PyPI Trusted Publishing (OIDC, zero long-lived API tokens) via `pypa/gh-action-pypi-publish`.
  - GitHub Release creation with wheel, sdist, and `SHA256SUMS.txt`.
  - Automated Homebrew tap formula version + SHA-256 bump.
- Update `README.md` quickstart commands (`uvx shearpin`, `pipx install shearpin`, `brew install ranveerd11/tap/shearpin`, `npx shearpin`) and tag/publish `v0.3.0`.
- Verify end-to-end clean install on fresh macOS and Linux environments from live registries.

### 3.2 Native Plugin Marketplaces & `npx` Distribution
- Create `.claude-plugin/plugin.json` and marketplace descriptor (`marketplace.json`) at repo root so Claude Code users can install directly via `/plugin marketplace add` and `/plugin install`.
- Create a thin, zero-dependency npm wrapper package (`packages/npm/shearpin/`) exposing `npx shearpin <cmd>` that verifies and invokes the pinned release wheel/binary with fail-closed integrity checks.
- Refresh `packages/fail-closed-agent-guard/SKILL.md` so the AAIF / `skills.sh` listing documents Domain Packs, `audit`, `scan`, `sandbox`, `allow-once`, `undo`, and `sync` (instead of only Phase 0).
- Prepare PR metadata for `anthropics/claude-plugins-official` and `skills.sh` indexing.

### 3.3 Core Scope Tightening (Security Plane vs. Optional Workflow Skills)
- Audit all 20 bundled skills in `core/skills/` and split them cleanly into two groups:
  - **Core Security & Harness Skills (installed by default)**: `tiered-workflow`, `security-reviewer`, `code-reviewer`, `pr-preparer`, `tdd-guide`, `openqodex`.
  - **Optional Role/Persona Skills (opt-in via `--with-workflow-skills` or separate companion repo)**: `quantum-computing-expert`, `ux-research-investigator`, `frontend-ui-builder`, `frontend-ux-architect`, `ui-ux-engineer`, `backend-api-architect`, `devops-orchestrator`, `playwright-frontend-qa`, `qa-bug-hunter`, `system-architect`, `staff-engineer-plan-reviewer`, `build-error-resolver`, `test-automation-specialist`, `reverse-engineer-anything`.
- Remove personal/niche clutter (`quantum-computing-expert`) from the default repository core so CISO and staff-engineer reviewers see a cohesive security control plane.
- Update `install.sh`, `verify-machine.sh`, manifest tracking, and integrity tests for the opt-in `--with-workflow-skills` flag.

### 3.4 Showcase `site/` & Documentation Parity
- Update `site/` (`GuardScrubberLab`, `ProvisioningBuilder`, `ArchitectureExplorer`, `ThreatAndSkillsSection`) to interactively demonstrate all shipped Sprint 1 and Sprint 2 capabilities:
  - Domain Security Packs (`infra`, `database`, `cloud`, `containers`, `publish`) toggleable inside the live playground.
  - Interactive walkthrough cards/simulators for `allow-once`, `undo`, `scan`, `audit --verify-chain`, OS `sandbox`, and Loop Circuit Breaker.
  - Live 50-case adversarial benchmark comparison widget + "Try to Break ShearPin" red-team challenge CTA linked directly to GitHub Security Advisories / issue templates.
- Update `site/scripts/generate-golden.py` and Vitest differential tests to cover domain pack decisions and updated branding.
- Update `docs/competitor_analysis.md`, `docs/harnesses.md`, `docs/policy.md`, and `CHANGELOG.md` so all shipped features and new Phase 3-6 roadmap links are current.

---

## Verification & Definition of Done

- [ ] `uvx shearpin --version`, `pipx install shearpin`, `brew install ranveerd11/tap/shearpin`, and `npx shearpin --version` all succeed from live public registries on clean macOS and Ubuntu hosts.
- [ ] `v0.3.0` Git tag and GitHub Release published with verified `SHA256SUMS.txt`.
- [ ] `.claude-plugin/plugin.json` validates against the Claude Code plugin schema and installs cleanly in a fresh session.
- [ ] Default `shearpin install --target auto` installs only the core security/harness skill set; `--with-workflow-skills` installs the optional bundle; `--uninstall` cleans both cleanly.
- [ ] `make verify-all` (`lint`, `test`, `benchmark`, `site-check`) passes 100% on both `ubuntu-latest` and `macos-latest`.
- [ ] `site/` live deployment reflects Sprint 1 & 2 features and `ShearPin` branding.

---

## Non-Goals (Deferred to Phase 4+)

- Rust core rewrite and `<2ms` fast path (Phase 4).
- Safe read-only auto-approve mode and 25+ declarative packs (Phase 4).
- Runtime MCP schema pinning and local Control UI (Phase 5).
