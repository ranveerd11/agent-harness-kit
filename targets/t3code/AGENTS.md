# Global Control-Surface Guidelines (T3 Code - Experimental)

T3 Code (`pingdotgg/t3code`) is a control surface that orchestrates your local CLI harnesses (Claude Code, Codex CLI, OpenCode). Keep safety enforcement inside each underlying CLI harness and keep repository rules portable in `AGENTS.md`.

## Recommended T3 Code Settings
- **Source control & issues -> Commits & pull requests**: Enable repository conventions so T3 Code reads each repo's `AGENTS.md`.
- **Worktrees**: Isolate feature branches in T3 Code worktrees; `setup-project.sh --target t3code` installs a worktree-aware Git `commit-msg` hook.

## Core Guardrails
- **No AI attribution** in commits, PRs, or code comments.
- **No em-dashes** (`U+2014`) in responses, commits, PRs, or docs.
- **Conventional commits** (`<type>(<scope>): <summary>`).
- **Proof of verification**: Always run the project's test suite and linter before marking a task done.
