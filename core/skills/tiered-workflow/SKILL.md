---
name: tiered-workflow
description: Asymmetric 4-tier engineering workflow routing mechanical checks to local hooks/indexes, parallel discovery to fast read-only scouts, visual/security review bridges to review-tier models, TDD implementation to builder-tier models, and 3-checkpoint audits to an independent Strategic Advisor.
---

# Tiered Engineering Workflow

Use this protocol on multi-file features, refactors, and long-running engineering tasks to protect working memory and enforce deterministic verification across any supported harness (Claude Code, Antigravity, Codex CLI, OpenCode, or T3 Code).

## Model & Compute Allocation

Configured centrally in your harness's `harness/models.env` (for example `~/.claude/harness/models.env`, `~/.gemini/config/harness/models.env`, `~/.codex/harness/models.env`, or `~/.config/opencode/harness/models.env`):

- **Tier 0 (Mechanical Harness, 0 tokens)**: Workspace `AGENTS.md`/`CLAUDE.md` maps, fail-closed `PreToolUse` safety guards (`global-harness-guard.py`), `openqodex-push-gate.py`, Git `commit-msg` hook, `context-mode` FTS5 sandbox, `openqodex` AST graph + scanners, and `modern-web-bridge.py`.
- **Tier 1A (Parallel Scout Swarm, `SCOUT_MODEL_ID`)**: Read-only parallel exploration via native read-only subagents (`repo-scout`) or `$HARNESS_ROOT/scripts/tier-dispatch.sh scout --cwd <repo> -- "<query>"`. Returns compact `<45 line` digests only.
- **Tier 1B (Visual & Security Review Bridges, `REVIEW_MODEL_ID`)**: Fresh-context headless evaluation for `openqodex-review` (22 scanners + AST diff triage) and visual review bridges, catching subtle security and concurrency issues before Tier 3.
- **Tier 2 (Lead Builder, `BUILDER_MODEL_ID`)**: Primary session driving fast Red-Green-Refactor TDD edits inside a clean context window.
- **Tier 3A (On-Call Strategic Advisor, `ADVISOR_MODEL_ID`)**: Independent reviewer, silent during routine bash/edit loops; summoned strictly at checkpoints via `$HARNESS_ROOT/scripts/tier-dispatch.sh advisor --checkpoint <plan|rabbit-hole|diff> --cwd <repo> -- "<context>"`.
- **Tier 3B (Deep / Cross-Vendor Escalation, `ADVISOR_DEEP_MODEL_ID` / `CROSS_VENDOR_ADVISOR_CMD`)**: Summoned via `--deep` on `tier-dispatch.sh advisor` for long-context, multimodal, or cross-vendor review.

## Effort Scaling, Write Ownership & Shared State

Intelligence runs in parallel; actions stay single-threaded.

| Task Size | Agents / Scouts | Rule |
|---|---|---|
| Localized fix / single fact | 1 (Builder only) | No team, no scouts |
| Cross-module comparison / multi-file feature | 2-4 read-only scouts + 1 Builder | Non-overlapping slices; one writer per file area |
| Broad codebase research / audit | Up to 6-10 read-only scouts | Strict slice boundaries; merge into files |
| Budget / timeout hit | Stop | Report partial findings and blockers; do not blindly retry |

- **One Writer Per Area**: Only one Builder writes to a given file area or branch at a time. All scouts and reviewers remain strictly read-only.

## Mandatory 4-Phase Execution Loop

### Phase 1: Bounded Contract & Scout Swarm
1. Lock **Deliverables**, **Constraints**, **Non-Goals**, and **Acceptance Criteria** (commands exiting `0`).
2. Offload broad file/symbol discovery to parallel Tier-1A scouts and `openqodex` (`graph_callers`, `graph_impact`, `graph_tests`). Keep raw command dumps out of main context using `context-mode`.
3. **5-Field Delegation Contract (Mandatory for Every Scout)**: Give every scout an explicit brief:
   - `TASK`: what to find or map, in one sentence.
   - `OUTPUT`: exact format the lead will merge (`<45 lines`).
   - `TOOLS`: which read-only tools/sources to use.
   - `BOUNDARY`: what not to touch and what sibling scouts already cover.
   - `DONE WHEN`: the concrete check that ends the scout's search.

### Phase 2: Checkpoint 1 - Pre-Lock Plan Audit
Before editing source files on any multi-file or schema/auth change, summon the Advisor:
```bash
$HARNESS_ROOT/scripts/tier-dispatch.sh advisor --checkpoint plan --cwd "$(pwd)" -- "<plan summary and target files>"
```
Resolve every blocker flagged before locking the plan.

### Phase 3: Focused TDD Build & Checkpoint 2 Circuit Breaker
1. Write failing tests first (**Red**), implement minimal passing logic (**Green**), then clean up (**Refactor**).
2. **No Workaround Rule**: If a check is wrong or a resource is unreachable, stop and state what is blocking you instead of working around it, skipping tests, or weakening assertions.
3. **2-Strike Rule (Checkpoint 2)**: If the same compiler or test error fails **twice**, stop autonomous patching immediately and run:
```bash
$HARNESS_ROOT/scripts/tier-dispatch.sh advisor --checkpoint rabbit-hole --cwd "$(pwd)" -- "<exact error output and attempted fixes>"
```
4. **3-Question Failure Triage (Before Escalating to `--deep`)**:
   - Did one agent fail alone with a clear brief? Fix the prompt/single-agent harness, or escalate to `--deep`.
   - Did good parts fail to fit together? Fix shared state and write ownership; a bigger model will not fix coordination drift.
   - Did "done" ship without evidence? Fix the verifier or gate.

### Phase 4: Sensors & Checkpoint 3 Diff Audit
1. Run all project verification sensors (linter, typechecker, test suite with >=80% coverage, and `openqodex-review`).
2. **Claim-to-Evidence Verification Contract**: Attach script-checkable evidence to Checkpoint 3 (test command, exit code, pass/coverage summary).
3. Summon the Advisor for final diff audit before declaring completion:
```bash
$HARNESS_ROOT/scripts/tier-dispatch.sh advisor --checkpoint diff --cwd "$(pwd)" -- "$(git status --short; git diff --stat)"
```
