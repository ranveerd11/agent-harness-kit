.PHONY: test lint check verify-all benchmark site-dev site-build site-test site-check

PYTHON ?= python3

test:
	@if $(PYTHON) -c "import pytest, yaml" >/dev/null 2>&1; then \
		$(PYTHON) -m pytest -v core/scripts/tests; \
	elif command -v uv >/dev/null 2>&1; then \
		uv run --no-project --with pytest --with pyyaml pytest -v core/scripts/tests; \
	else \
		echo "Install pytest and pyyaml (or uv) to run tests." >&2; exit 1; \
	fi

lint:
	@bash -n install.sh verify-machine.sh core/templates/setup-project.sh \
		targets/claude-code/tier-dispatch.sh \
		targets/antigravity/tier-dispatch.sh \
		targets/codex/tier-dispatch.sh \
		targets/opencode/tier-dispatch.sh \
		targets/t3code/t3code-bridge.sh
	@if command -v shellcheck >/dev/null 2>&1; then \
		shellcheck -S warning install.sh verify-machine.sh core/templates/setup-project.sh \
			targets/claude-code/tier-dispatch.sh \
			targets/antigravity/tier-dispatch.sh \
			targets/codex/tier-dispatch.sh \
			targets/opencode/tier-dispatch.sh \
			targets/t3code/t3code-bridge.sh; \
	else \
		echo "shellcheck not installed; bash -n syntax check passed."; \
	fi

check: lint test

verify-all: check benchmark site-check

benchmark:
	$(PYTHON) benchmarks/run_benchmark.py --assert-perfect

site-dev:
	npm --prefix site run dev

site-build:
	npm --prefix site run build

site-test:
	$(PYTHON) site/scripts/generate-golden.py --check
	npm --prefix site run test:coverage

site-check:
	$(PYTHON) site/scripts/generate-golden.py --check
	npm --prefix site run check
