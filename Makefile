TESTS :=

.PHONY: all dev run lint format test test-unit test-integration test-package test-gui check-lifecycle fixtures coverage audit doc build check

# If the user selects a specific test pattern to run, set pytest to fail fast
# and only run tests that match the pattern. Otherwise, run the full suite.
ifneq ($(TESTS),)
	TEST_ARGS := -x -k $(TESTS)
else
	TEST_ARGS :=
endif

all:
	@echo "make dev | lint | test | test-unit | test-integration | check-lifecycle"
	@echo "nix develop --command make test-package   Test the built Nix CLI with IDA"
	@echo "IDAC_NEXUS_GUI_RECORD_ID=... make test-gui   Test an open disposable Nexus GUI database"
	@echo "IDA_IDAT=... make fixtures   Rebuild the Mach-O ARM64 fixtures on Apple Silicon"

dev:
	uv run --group dev idac --version

run:
	uv run idac $(ARGS)

lint:
	uv run --group lint ruff format --check
	uv run --group lint ruff check
	uv run --group lint ty check

format:
	uv run --group lint ruff format
	uv run --group lint ruff check --fix

test:
	uv run --group test pytest -q $(T) $(TEST_ARGS)

test-unit:
	uv run pytest -q -m "not requires_ida"

test-integration:
	uv run pytest -q -m "requires_ida"

test-package:
	package=$$(nix build --no-link --print-out-paths) && \
		IDAC_TEST_EXECUTABLE="$$package/bin/idac" uv run --locked pytest -q \
		tests/test_nexus_headless_lifecycle.py::test_cli_runs_hcli_and_opens_an_idalib_database

test-gui:
	@test -n "$$IDAC_NEXUS_GUI_RECORD_ID" || { echo "Select the exact READY record of a disposable GUI database using idac targets list --json" >&2; exit 1; }
	IDAC_RUN_NEXUS_GUI_TESTS=1 uv run --locked pytest -q -m nexus_gui_live

check-lifecycle:
	bash docs/lifecycle/run.sh

fixtures:
	@test "$$(uname -sm)" = "Darwin arm64" || { echo "Rebuilding the committed fixtures requires Apple Silicon macOS" >&2; exit 1; }
	bash fixtures/scripts/build_tiny.sh
	bash fixtures/scripts/build_handler_hierarchy.sh
	bash fixtures/scripts/make_idbs.sh
	bash fixtures/scripts/make_handler_hierarchy_idbs.sh

coverage:
	uv run pytest -q --cov=idac --cov-report=term-missing

audit:
	uv audit --locked

doc:
	@echo "No generated documentation set up"

build:
	uv build

check: lint test audit
