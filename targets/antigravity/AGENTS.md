# Global Rules
@[Agentic Coding Standards](~/.gemini/config/rules/agentic_coding_standards.md)

<!-- openqodex:start -->
Before any `git push`, review the change with the openqodex skill.
<!-- openqodex:end -->

## Global Harness Pointers
- **Tiered Execution**: Follow the `tiered-workflow` skill (`~/.gemini/config/skills/tiered-workflow/SKILL.md`) for multi-file features, refactors, and audits.
- **Model Allocation**: Resolved centrally from `~/.gemini/config/harness/models.env` via `~/.gemini/config/scripts/tier-dispatch.sh`.
- **Open-Source Contributions**: Apply `~/.gemini/config/rules/open_source_contributor.md` whenever working on public open-source repositories or GitHub issues.
