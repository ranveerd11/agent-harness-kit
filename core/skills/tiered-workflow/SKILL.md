---
name: tiered-workflow
description: Asymmetric 4-tier engineering workflow routing mechanical checks to local hooks/indexes, parallel discovery to Gemini 4 Hydrogen (High) scouts, visual/security review bridges to Gemini 4 Neon (High), TDD implementation to Gemini 4 Neon (Medium), and 3-checkpoint audits to Claude Sonnet 5.5 (Medium) with Gemini 4 Neon (XHigh) deep escalation.
---

# Tiered Engineering Workflow

Use this protocol on multi-file features, refactors, and long-running engineering tasks to protect working memory and enforce deterministic verification.

## Model & Compute Allocation
Configured centrally in `~/.gemini/config/harness/models.env`:
- **Tier 0 (Mechanical Harness — 0 tokens)**: Workspace `AGENTS.md` maps, `.agents/hooks.json` (`PreToolUse` safety guards), `context-mode` FTS5 sandbox, `openqodex` AST graph + scanners, `modern-web-guidance` local web-platform RAG/legacy scanner (`~/.gemini/config/scripts/tier-dispatch.sh web-guidance`), and `hallmark` static + headless Chrome pixel linter (`sloplint.mjs --render`).
- **Tier 1A (Parallel Scout Swarm — `SCOUT_MODEL_ID="gemini-4-hydrogen-high"`)**: Read-only parallel exploration via native `flash` subagents (`repo-scout` / `research`) or `~/.gemini/config/scripts/tier-dispatch.sh scout --cwd <repo> -- "<query>"`. Returns compact `<45 line` digests only.
- **Tier 1B (Visual & Security Review Bridges — `REVIEW_MODEL_ID="gemini-4-neon-high"`)**: Fresh-context headless evaluation for `openqodex-review` (22 scanners + AST diff triage) and `hallmark-review` (multimodal PNG screenshot critique), catching subtle security and concurrency issues before Tier 3, falling back to `SCOUT_MODEL_ID` if unset.
- **Tier 2 (Lead Builder — `BUILDER_MODEL_ID="gemini-4-neon-medium"`)**: Primary session driving fast Red-Green-Refactor TDD edits inside a clean context window (~2.4x faster and >2x more quota-efficient than High). Escalate the session to `gemini-4-neon-high` when modifying sensitive auth, HIPAA/PHI, or complex concurrency code, drop to `gemini-4-neon-low` when conserving quota, or use `Orchestrator (Neon)` (`gemini-pro-orchestrator-neon`) for large multi-file sessions while keeping Tier 0 hooks and Tier 3 checkpoints active.
- **Tier 3A (On-Call Strategic Advisor — `ADVISOR_MODEL_ID="claude-sonnet-5-5-medium"`)**: Independent cross-vendor reviewer, silent during routine bash/edit loops; summoned strictly at checkpoints via `~/.gemini/config/scripts/tier-dispatch.sh advisor --checkpoint <plan|rabbit-hole|diff|apply-review> --cwd <repo> -- "<context>"`.
- **Tier 3B (Deep / Long-Context / Multimodal Escalation — `ADVISOR_DEEP_MODEL_ID="gemini-4-neon-xhigh"`)**: Summoned via `--deep` on `tier-dispatch.sh advisor` when an audit needs a 1M-token context window, native PDF/Office/multimodal inspection, or fallback if Anthropic quota is depleted.

## Mandatory 4-Phase Execution Loop

### Phase 1: Bounded Contract & Scout Swarm
1. Lock **Deliverables**, **Constraints**, **Non-Goals**, and **Acceptance Criteria** (commands exiting `0`).
2. Offload broad file/symbol discovery to parallel Tier-1A scouts and `openqodex` (`graph_callers`, `graph_impact`, `graph_tests`). Keep raw command dumps out of main context using `context-mode`.
3. **Frontend / Web UI Pre-Flight (When Touching HTML, CSS, DOM, or Client JS)**:
   - Query `modern-web-guidance` first (`~/.gemini/config/scripts/tier-dispatch.sh web-guidance search "<2-5 word query>"` → `retrieve "<id>"`) so Baseline web platform APIs (`<dialog>`, `popover`, CSS anchor positioning, container queries, view transitions, CWV) replace obsolete habits or unnecessary JS dependencies.
   - Route visual design by task intent: `hallmark` for new pages/components or explicit `/hallmark redesign` (verified via `sloplint.mjs --render` and `tier-dispatch.sh hallmark-review` on `REVIEW_MODEL_ID`), `unslop` for cleaning up AI tells on existing layouts, and `stageshow` for animated product demos.

### Phase 2: Checkpoint 1 — Pre-Lock Plan Audit
Before editing source files on any multi-file or schema/auth change, summon the Advisor:
```bash
~/.gemini/config/scripts/tier-dispatch.sh advisor --checkpoint plan --cwd "$(pwd)" -- "<plan summary and target files>"
```
Add `--deep` for 1M-token cross-repo plans or multimodal/PDF-heavy specifications. Resolve every blocker flagged before locking the plan.

### Phase 3: Focused TDD Build & Checkpoint 2 Circuit Breaker
1. Write failing tests first (**Red**), implement minimal passing logic (**Green**), then clean up (**Refactor**).
2. **2-Strike Rule (Checkpoint 2)**: If the same compiler or test error fails **twice**, stop autonomous patching immediately and run:
```bash
~/.gemini/config/scripts/tier-dispatch.sh advisor --checkpoint rabbit-hole --cwd "$(pwd)" -- "<exact error output and attempted fixes>"
```

### Phase 4: Sensors & Checkpoint 3 Diff Audit
1. Run all project verification sensors (linter, typechecker, test suite with >=80% coverage, and `~/.gemini/config/scripts/tier-dispatch.sh openqodex-review --cwd "$(pwd)"`).
2. Summon the Advisor for final diff audit before declaring completion:
```bash
~/.gemini/config/scripts/tier-dispatch.sh advisor --checkpoint diff --cwd "$(pwd)" -- "$(git status --short; git diff --stat)"
```
3. **Fast `/apply` Job-Application Mode (`ai-job-search`)**:
   - Dispatch parallel portal searches (`/scrape`), posting retrieval, and batch rubric scoring (`/rank`) to Tier-1A Scouts (`gemini-4-hydrogen-high`).
   - Draft and compile tailored LaTeX CV (`lualatex`) and cover letter (`xelatex`) on the Tier-2 Builder (`gemini-4-neon-medium`).
   - Invoke the Tier-3 Advisor (`claude-sonnet-5-5-medium`, or `--deep` for `gemini-4-neon-xhigh` direct PDF/visual audit) once at `/apply` Step 3 for the Hiring-Manager & Factual-Grounding Audit:
     ```bash
     ~/.gemini/config/scripts/tier-dispatch.sh advisor --checkpoint apply-review --cwd "$(pwd)" -- "<draft paths, posting summary, and profile pointers>"
     ```
   - Trigger `--checkpoint rabbit-hole` automatically if `lualatex`/`xelatex` or `tools/verify_layout.py` fails twice on the same layout or page-count error.
