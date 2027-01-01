#!/usr/bin/env python3
"""Team policy bundle sync for agent-harness-kit (Sprint 2 Workstream 2.4).

Populated in Workstream 2.4; stub registered in Commit 2.0b for schema handshake
and installer/AAIF parity.
"""

from __future__ import annotations

import sys

HARNESS_SCHEMA_VERSION = "1.2.0"
ACTIVE = False


def cli_main(argv: list[str] | None = None) -> int:
    sys.stderr.write("harness-kit sync is not yet enabled in this build.\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(cli_main())
