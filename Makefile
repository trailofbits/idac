TESTS :=

.PHONY: all dev run lint format test test-unit test-integration check-lifecycle coverage audit doc build check

# If the user selects a specific test pattern to run, set pytest to fail fast
# and only run tests that match the pattern. Otherwise, run the full suite.
ifneq ($(TESTS),)
	TEST_ARGS := -x -k $(TESTS)
else
	TEST_ARGS :=
endif

all:
	@echo "make dev | lint | test | test-unit | test-integration | check-lifecycle"

dev:
	uv run --exact --group dev python --version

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

check-lifecycle:
	bash docs/lifecycle/run.sh

coverage:
	uv run pytest -q --cov=idac --cov-report=term-missing

audit:
	uv audit --locked

doc:
	@echo "No generated documentation set up"

build:
	uv build

check: lint test audit
