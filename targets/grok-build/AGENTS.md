# Global Engineering Standards (Grok Build Harness)

1. Follow `rules/agentic_coding_standards.md` and `skills/tiered-workflow/SKILL.md`.
2. Never include AI attribution or Unicode em-dashes in commits, PRs, code, or docs.
3. Fail-closed `PreToolUse` hooks are installed for both Grok Build TUI (`~/.grok/hooks/agent-harness-guard.json`) and Desktop App (`~/.cursor/hooks.json`).
4. For project-level hooks, run `/hooks-trust` (or `--trust`) once per workspace to register trust in `~/.grok/trusted_folders.toml`.
