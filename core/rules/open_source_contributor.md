---
trigger: model_decision
description: "Apply whenever working on public open-source repositories, auditing GitHub issues (5-Rule SOSEP protocol), or drafting public PR and issue comments."
---

# Open Source Contributor Rules (SOSEP Protocol)

Apply these guidelines when contributing to public open-source repositories, triaging GitHub issues, or drafting public PR and issue comments.

## Contributor Identity

Use the contributor's local `git config user.name` and `git config user.email` (or configure local overrides in your personal rules file). Never commit personal tokens or unrelated author metadata.

## 5-Rule SOSEP Issue Audit Protocol

Before suggesting an issue to work on, verify:

1. **Recency**: Issue created or updated within `< 14 days`. Ignore stale issues.
2. **Zero Assignees**: Must be unassigned.
3. **Zero Open PRs**: `gh pr list --search "<issue_number>"` returns 0 open PRs.
4. **No Comment Claims**: No active contributor has claimed the issue.
5. **Reproducible / Maintainer Tagged**: Verified bug or `help wanted` / `good first issue` label.

## Humanized Commenting Standard

- **Natural Developer Voice**: Write comments in a concise, natural human tone.
- **No Robotic Templates**: Avoid generic bot headers or boilerplate checklists.
- **Personal Ownership**: State concrete reproduction steps and findings clearly.

## Execution Rules

- Post a clear technical proposal and request assignment where appropriate before opening PRs.
- Run local unit tests and linters before committing.
- Follow the repository's commit convention (default: `fix(<scope>): summary (#<issue_number>)`).
