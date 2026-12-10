# Global Engineering Contract

@~/.claude/rules/agentic_coding_standards.md

<!-- openqodex:start -->
Before any `git push`, review the change with the openqodex skill (`~/.claude/scripts/tier-dispatch.sh openqodex-review --cwd "$(pwd)"`).
<!-- openqodex:end -->

## Global Harness Pointers
- **Tiered Execution**: Follow `~/.claude/skills/tiered-workflow/SKILL.md` for multi-file features, refactors, and audits.
- **Model Allocation**: Resolved centrally from `~/.claude/harness/models.env` via `~/.claude/scripts/tier-dispatch.sh`.
- **Native Subagents**: Use `repo-scout` (read-only Haiku) for parallel discovery and `strategic-advisor` (read-only Opus) or `tier-dispatch.sh advisor` for fresh-context checkpoints.
- **Open-Source Contributions**: Apply `~/.claude/rules/open_source_contributor.md` whenever working on public open-source repositories or GitHub issues.
