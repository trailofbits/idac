TESTS :=

.PHONY: all dev run lint format test test-unit test-integration fixtures coverage audit doc build check

# If the user selects a specific test pattern to run, set pytest to fail fast
# and only run tests that match the pattern. Otherwise, run the full suite.
ifneq ($(TESTS),)
	TEST_ARGS := -x -k $(TESTS)
else
	TEST_ARGS :=
endif

all:
	@echo "Run my targets individually!"
	@echo "IDA_IDAT=... make fixtures   Rebuild the Mach-O ARM64 fixtures on Apple Silicon"

dev:
	uv sync --group dev

run:
	uv run idac $(ARGS)

lint:
	uv sync --group lint
	uv run ruff format --check
	uv run ruff check
	uv run ty check

format:
	uv sync --group lint
	uv run ruff format
	uv run ruff check --fix

test:
	uv sync --group test
	uv run pytest -q $(T) $(TEST_ARGS)

test-unit:
	uv run pytest -q -m "not requires_ida"

test-integration:
	uv run pytest -q -m "requires_ida"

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
