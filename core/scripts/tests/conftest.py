"""Shared pytest fixtures for hermetic test execution.

Isolates XDG_STATE_HOME per test so running pytest never pollutes the developer's
real ~/.local/state/agent-harness-kit/ audit log or circuit-breaker sessions.
"""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _isolate_xdg_state_home(tmp_path, monkeypatch):
    state_dir = tmp_path / "_pytest_xdg_state"
    state_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("XDG_STATE_HOME", str(state_dir))
    monkeypatch.delenv("HFY_AUDIT_FILE", raising=False)
