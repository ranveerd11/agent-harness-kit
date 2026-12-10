---
trigger: model_decision
description: "Apply whenever working on public open-source repositories, auditing GitHub issues (5-Rule SOSEP protocol), or drafting public PR and issue comments."
---

# Global Open Source Contributor Rules (SOSEP Protocol)

Whenever working on open-source repositories or searching for GitHub issues for Ranveer Deshmukh (`ranveerd11`), strictly apply the following guidelines:

---

## 👤 Contributor Identity
- **Contributor**: Ranveer Deshmukh (`ranveerd11`)
- **Email**: `ranveer.deshmukh110804@gmail.com`

---

## 🛡️ 5-Rule SOSEP Issue Audit Protocol
Before suggesting any issue to the user, execute an automated verification check ensuring:

1. **Recency**: Issue created/updated within **< 14 days**. Ignore old/stale issues.
2. **Zero Assignees**: Must be unassigned.
3. **Zero Open PRs**: `gh pr list --search "<issue_number>"` returns 0 open PRs.
4. **No Comment Claims**: No active developer working on it.
5. **Reproducible Code / Maintainer Tagged**: Verified bug or `help wanted` / `good first issue` label.

---

## 🗣️ Humanized Commenting Standard (CRITICAL)
- **Natural Developer Voice**: Comments must be written in a warm, natural, human tone.
- **No Robotic Templates**: Avoid `### Technical Analysis & Proposed Fix` headers or generic bot templates.
- **Personal Ownership**: Express personal hands-on involvement (*"I reproduced this locally..."*, *"I dug into the source..."*).

---

## 📋 Execution Rules
- Always post humanized technical proposal comment and request assignment before opening PRs.
- Always run local unit tests and linters before committing.
- Commit format: `fix(<scope>): summary (#<issue_number>)`.
