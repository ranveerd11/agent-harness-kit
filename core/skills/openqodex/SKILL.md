---
name: openqodex
description: >-
  Automated code review, multi-scanner security auditing, and AST code-graph intelligence.
  Use before any git push, during PR preparation, when asked to review changes,
  run security or secret audits, inspect call hierarchies, or assess refactor blast radius.
---

# OpenQodex: Code Review & Code Intelligence

OpenQodex provides local-first code reviews and deep code graph intelligence. It runs 22 deterministic scanners (detecting secrets, OWASP vulnerabilities, dependency CVEs, linters, IaC flaws, and SQL migration issues) filtered strictly to changed lines, supports agent-led cross-examination of findings, and exposes an AST code graph over Model Context Protocol (MCP).

---

## When to Run

- **Before any `git push`**: Ensure no hardcoded secrets, security vulnerabilities, or broken contracts are pushed to remotes.
- **During Pull Request preparation**: Audit uncommitted or unpushed commits alongside test suites.
- **During Implementation Planning & Refactoring**: Use the code graph tools (`graph_callers`, `graph_impact`, `graph_path`) to check caller sites and blast radius before changing signatures or deleting code.
- **Security & Secret Audits**: Run on demand to check compliance across modified files.

---

## Code Review Workflow

### 1. Execute Antigravity-Native OpenQodex Review
Because bare `openqodex review` looks for a standalone `claude` or `codex` CLI binary, always run the Antigravity-native Tier-0/Tier-1 bridge from the repository root:
```bash
~/.gemini/config/scripts/tier-dispatch.sh openqodex-review --cwd "$(pwd)"
```
To review the entire repository instead of unpushed commits:
```bash
~/.gemini/config/scripts/tier-dispatch.sh openqodex-review --cwd "$(pwd)" -- --all
```

> [!NOTE]
> Under the hood, `tier-dispatch.sh openqodex-review` runs [`openqodex-agy-review.py`](file:///Users/ranveerdeshmukh/.gemini/config/scripts/openqodex-agy-review.py), which:
> 1. Executes `npx -y openqodex@0.12.0 review --agent` (running all 22 deterministic scanners + AST impact graph and generating `brief.md`).
> 2. Evaluates `brief.md` headlessly on `REVIEW_MODEL_ID` (`gemini-4-neon-high`, falling back to `SCOUT_MODEL_ID`) with strict schema validation to write `agent-findings.json`.
> 3. Executes `npx -y openqodex@0.12.0 review --finalize` to generate `report.html`, `report.md`, and the signed `~/.openqodex/receipts/` push-gate receipt.

### 2. Present Receipt to Developer
Display the summary receipt exactly as printed or formatted:
- **Verdict**: `passed` or `blocked`
- **Findings Table**: Number, Severity (`critical`, `major`, `minor`, `nitpick`, `info`), Category, Title, File, and Line
- **Full Report Path**: Provide the link to `.openqodex/reviews/<timestamp>/report.html` and `report.md`

### 3. Solicit User Direction
Ask the developer:
> *"Fix all findings, or tell me which specific ones to address?"*

Do not alter code before the developer responds, unless they explicitly stated earlier to fix everything.

### 4. Inspect Detailed Findings
Print the comprehensive details and remediation steps for the chosen findings:
```bash
npx -y openqodex@0.12.0 findings 1,3
```
Or for all findings:
```bash
npx -y openqodex@0.12.0 findings all
```

### 5. Remediate & Re-evaluate
Apply surgical fixes for the requested findings. After completing the modifications, re-run:
```bash
~/.gemini/config/scripts/tier-dispatch.sh openqodex-review --cwd "$(pwd)"
```
to obtain a clean `passed` receipt and unlock the pre-push gate.

---

## AST Code Graph Intelligence (MCP)

OpenQodex provides 20 AST code intelligence tools through its MCP server (`openqodex`). Use these tools during planning and refactoring to inspect relationships without flooding your context window with raw source files:

| Tool | Purpose |
|---|---|
| `graph_callers` | Identifies inbound call sites for a function, method, or class. Essential before modifying signatures. |
| `graph_callees` | Lists all outbound calls made by a function or method. |
| `graph_impact` | Computes the blast radius of a change (callers 1-2 hops out, callees, importers of changed files). |
| `graph_path` | Finds the shortest call/inheritance chain between two symbols or files. |
| `graph_references` | Finds everywhere a symbol is used as a value or type annotation. |
| `graph_implementers` | Lists classes or interfaces that extend or implement a given type. |
| `graph_routes` | Maps API endpoints/routes to their backend request handlers. |
| `graph_tests` | Identifies tests that invoke or reference a symbol. |
| `graph_cycles` | Detects cyclic imports among files or workspace projects. |
| `graph_changes` | Identifies breaking changes in public API contracts against the git base branch. |
| `graph_refresh` | Rebuilds the graph index from the current work tree after modifying files. |

CLI Equivalent:
```bash
npx -y openqodex@0.12.0 graph callers <symbol>
npx -y openqodex@0.12.0 graph impact
npx -y openqodex@0.12.0 graph status
```

---

## Safety Guardrails & Rules

1. **Review First, Then Fix**: Never alter code before presenting findings and receiving developer consent.
2. **Push Gate Compliance**: Do not run `git push` if the verdict is `blocked`, unless the developer explicitly instructs to proceed after viewing the findings.
3. **Never Bypass Gates Unilaterally**: Never set `OPENQODEX_SKIP=1`. That switch is reserved exclusively for the human developer.
4. **Custom Scanners**: Never execute `openqodex trust` without prior developer confirmation, as it authorizes downloading and executing third-party binaries.
