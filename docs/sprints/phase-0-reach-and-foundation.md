# Phase 0 Sprint: Reach, Parity & Policy Foundation

- **Parent Strategy**: [Competitor Analysis & Product Strategy (Path C)](../competitor_analysis.md)
- **Verified Protocol Reference**: [Verified Target Harness Protocol Matrix (Dec 28, 2026)](../harness-protocol-facts.md)
- **Target Window**: Weeks 1-4
- **Strategic Theme**: Multiply addressable surface area across modern IDE and control-plane harnesses, achieve cross-harness secret-scrubbing parity, remove installation friction, and introduce declarative user policy while preserving zero-dependency fail-closed invariants.
- **Explicit Scope Decision (verified Dec 28, 2026)**: Skip Gemini CLI (obsolete; Antigravity CLI is its successor and is already a first-class stable target). Prioritize **Grok Build** (formerly Cursor, rebranded Nov 30, 2026; covering both Grok Build TUI `~/.grok/hooks/*.json` and Grok Build Desktop App `~/.cursor/hooks.json`), **GitHub Copilot**, and **graduating T3 Code (`pingdotgg/t3code`)** plus an extensible adapter contract for newer control surfaces.

---

## Sprint Goals

1. Expand first-class, fail-closed harness support to **Grok Build** (TUI + Desktop App) and **GitHub Copilot**, and graduate **T3 Code** from experimental to stable.
2. Bring `PostToolUse` secret redaction to parity across all hook-capable targets (not only Antigravity).
3. Reduce time-to-first-value from ~2 minutes (`git clone` + `./install.sh`) to ~10 seconds (`uvx` / `pipx` / `brew` + `skills.sh`).
4. Decouple user/team rules from Python source code via a declarative `policy.yaml` with monotonic security guarantees, and block pipe-to-shell execution vectors out of the box.

---

## Workstreams & Deliverables

### 0.1 Surface Expansion & Modern Harness Leadership
- **Grok Build Adapter (`targets/grok-build/`, formerly Cursor)**:
  - Normalize both Grok Build **TUI** (`PreToolUse`, PascalCase) and **Desktop App / Agents Window** (`preToolUse`, `beforeShellExecution`, camelCase) stdio JSON payloads in `core/scripts/global-harness-guard.py`.
  - Generate and merge both `~/.grok/hooks/agent-harness-guard.json` (TUI) and `~/.cursor/hooks.json` (Desktop App legacy path preserved post-rebrand) with explicit `"failClosed": true` (overriding Grok Build's fail-open default) and explicit `timeout` override.
  - Extend `core/templates/setup-project.sh` to sync project rules from `AGENTS.md` and document `/hooks-trust` / `--trust` onboarding for project hooks.
  - Add `--target grok-build` (with `--target cursor` alias for smooth migration) to `install.sh` and fail-closed probes to `verify-machine.sh`.
- **GitHub Copilot Adapter (`targets/copilot/`)**:
  - Normalize Copilot `preToolUse` JSON payloads (`toolName`, `toolArgs`, `sessionId`, `workingDirectory`) in `core/scripts/global-harness-guard.py`.
  - Generate versioned (`"version": 1`) user-level (`${COPILOT_HOME:-~/.copilot}/hooks/agent-harness-guard.json`) and repo-level (`.github/hooks/agent-harness-guard.json`) hook configs using platform-specific `"bash"` command keys and explicit `"failClosed": true` (overriding Copilot's fail-open default).
  - Sync `.github/copilot-instructions.md` from `AGENTS.md` in `setup-project.sh`, and add `--target copilot` to `install.sh` and `verify-machine.sh`.
- **OpenAI Codex CLI Native Hook Upgrade (`targets/codex/`)**:
  - Upgrade `targets/codex/` from sandbox-only to native fail-closed `PreToolUse` enforcement via `${CODEX_HOME:-~/.codex}/hooks.json` (`exit 2` on block, `stderr` reason).
  - Surface Codex's hash-based `/hooks` trust approval step during `install.sh` and check hook readiness in `verify-machine.sh`.
- **T3 Code Graduation (`targets/t3code/` - Experimental -> Stable)**:
  - Harden `targets/t3code/t3code-bridge.sh` with deterministic health checks across all underlying local CLIs (`claude`, `codex`, `opencode`, `agy`, `grok`), automatic guard-drift detection, on-demand MCP endpoint verification, and structured JSON status output.
  - Add end-to-end tests for T3 Code provisioning, uninstall, and bridge verification in `core/scripts/tests/`.
  - Document a clean Control-Plane Adapter Contract in `docs/harnesses.md` so newer emerging control surfaces (e.g., Conductor, Superset, Vibe Kanban) can plug into the same Tier-0 safety layer with minimal boilerplate.

### 0.2 Cross-Harness `PostToolUse` Secret Scrubber Parity
- Generalize `core/scripts/post-tool-secret-scrubber.py` with protocol-specific output adapters while strictly maintaining its **fail-open** invariant (exit 0 on malformed JSON, >2 MiB payloads, or unexpected errors):
  - **Claude Code** (`PostToolUse` in `settings.base.json`): emits `{"updatedToolOutput": "<redacted>"}` (with legacy `updatedMCPToolOutput` compatibility).
  - **Antigravity CLI** (`PostToolUse` in `hooks.json`): emits `{"overwriteResult": "<redacted>"}` (existing baseline).
  - **Grok Build** (TUI `PostToolUse` / Desktop App `postToolUse` where output rewriting is supported).
  - *(Verified runtime constraint: OpenCode's `tool.execute.after` ignores mutations to `output.output`, and Copilot's `postToolUse` is guidance/audit-only; those harnesses rely on `PreToolUse` secret-path/shell blocking and will use post-tool hooks for Phase 1 audit logging instead.)*
- Expand redaction patterns to cover GCP/Azure service account JSON blocks, `.env` key-value dumps, and additional SaaS tokens while maintaining ReDoS-safe bounded regexes.

### 0.3 Frictionless Packaging & AAIF Distribution
- **Python CLI Entrypoint (`harness-kit`)**:
  - Expose a thin stdlib CLI package in `pyproject.toml` (`harness-kit install`, `verify`, `doctor`, `init-repo`, `uninstall`) wrapping `install.sh`, `verify-machine.sh`, and `setup-project.sh`.
  - Support zero-clone execution via `uvx agent-harness-kit` and `pipx install agent-harness-kit`.
- **Homebrew Tap**:
  - Create a release workflow and Homebrew formula (`brew install ranveerd11/tap/agent-harness-kit`).
- **AAIF / `skills.sh` Packaging**:
  - Verify `packages/fail-closed-agent-guard/SKILL.md` conforms strictly to the Linux Foundation AAIF `agentskills.io` spec and prepare it for `skills.sh` listing so users discover the full kit via `npx skills add`.

### 0.4 Declarative Policy (`policy.yaml`) & Pipe-to-Shell Defense
- **Declarative Policy Engine**:
  - Add a zero-dependency policy loader (supporting JSON and a minimal safe subset of YAML/TOML, or stdlib `tomllib` on Python 3.11+ with JSON fallback on 3.9-3.10) reading `~/.config/agent-harness-kit/policy.yaml` (or `.toml`) and optional repo-local `.harness-policy.yaml`.
  - Support severity tiers (`deny`, `ask`, `allow_safe_exceptions`) for custom command patterns, protected file globs, and allowed branch targets.
  - **Security invariant (Monotonicity)**: Repo-local policy files may only *tighten* (add denies/protections) and can **never** weaken or disable global fail-closed protections, defeating malicious-repo policy-downgrade attacks.
- **Pipe-to-Shell Blocking**:
  - Detect and block remote-script execution pipelines (`curl ... | sh`, `curl ... | bash`, `wget -O- ... | zsh`, `base64 -d | sh`, process-substitution `bash <(curl ...)`) inside `global-harness-guard.py`'s POSIX preprocessor.

---

## Verification & Definition of Done

- [ ] `make check` passes on both `ubuntu-latest` and `macos-latest` in GitHub Actions CI.
- [ ] `verify-machine.sh --target auto --skip-live` executes fail-closed probes for Claude Code, Antigravity, Codex, OpenCode, T3 Code, Grok Build, and Copilot.
- [ ] Unit tests cover: Grok Build (TUI + Desktop App) & Copilot protocol normalization, T3 Code stable bridge checks, cross-harness secret scrubber outputs, pipe-to-shell bypass variants, and monotonic repo-local policy enforcement (confirming a repo cannot disable global rules).
- [ ] `uvx` / `pipx` local install and `--uninstall` round-trip cleanly with zero leftover files.
- [ ] `docs/harnesses.md` and `README.md` updated with new targets and one-command install instructions.

---

## Non-Goals (Deferred to Phase 1/2)

- Modular 50-pack infra/DB/cloud rule libraries (Phase 1).
- Hash-chained audit log and runaway-loop circuit breaker (Phase 1).
- OS sandbox wrapping (`sandbox-runtime`) and `allow-once` break-glass tokens (Phase 2).
- Gemini CLI support (intentionally skipped; superseded by Antigravity CLI).
