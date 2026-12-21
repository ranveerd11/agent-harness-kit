# Global Rules
@[Agentic Coding Standards](~/.gemini/config/rules/agentic_coding_standards.md)

<!-- openqodex:start -->
Before any `git push`, review the change with the openqodex skill.
<!-- openqodex:end -->

## Global Harness Pointers
- **Tiered Execution**: Follow the `tiered-workflow` skill (`~/.gemini/config/skills/tiered-workflow/SKILL.md`) for multi-file features, refactors, and audits.
- **Model Allocation**: Resolved centrally from `~/.gemini/config/harness/models.env` via `~/.gemini/config/scripts/tier-dispatch.sh`.
- **Open-Source Contributions**: Apply `~/.gemini/config/rules/open_source_contributor.md` whenever working on public open-source repositories or GitHub issues.

## Turn Batching & Tool Efficiency
Every turn re-sends the full conversation, so batch independent work:
- **Parallel tool calls**: Issue every independent search, read, write, or edit needed next in a single turn. Avoid single-call turns whenever multiple independent operations are ready.
- **Batched searches and reads**: Run all independent searches at once and read all needed files in the same turn. For files you need to edit or inspect directly, read whole files within the tool's limit; otherwise read substantial ranges plus the top of the file (for headers/imports) if you may edit it. (For large-data analysis or reconnaissance, still prefer `context-mode` over dumping huge files.)
- **Batched writes and edits**: Create or edit all independent files in one turn once you have their contents.
- **Shell chaining**: Chain dependent shell steps with `&&` and independent checks with `;` so execution, validation, and status/diff checks run in one command across all affected targets. When a command fails, fix all reported errors before re-running.
- **No redundant work**: Never repeat a search or re-read unchanged content already in context, and do not re-run passing tests or diffs without new edits.
- **Never skip checks**: Efficiency never means skipping required verification or tests to save turns.
