.PHONY: install check test validate

install:
	uv sync

check:
	uv run ruff check vault tests
	uv run ruff format --check vault tests
	uv run python -m compileall -q vault tests
	uv run mypy vault

test:
	uv run python -m pytest

validate: check test
