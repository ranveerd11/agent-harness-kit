# Global Engineering Standards (GitHub Copilot Harness)

1. Follow `rules/agentic_coding_standards.md` and `skills/tiered-workflow/SKILL.md`.
2. Never include AI attribution or Unicode em-dashes in commits, PRs, code, or docs.
3. Fail-closed `preToolUse` hooks are installed in `${COPILOT_HOME:-~/.copilot}/hooks/agent-harness-guard.json` and can be synced per-repo via `setup-project.sh --target copilot` (creating `.github/copilot-instructions.md` and `.github/hooks/agent-harness-guard.json`).
