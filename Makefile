.PHONY: install check test validate

install:
	uv sync

check:
	.venv/bin/ruff check vault tests
	.venv/bin/ruff format --check vault tests
	.venv/bin/python -m compileall -q vault tests

test:
	.venv/bin/python -m pytest

validate: check test
