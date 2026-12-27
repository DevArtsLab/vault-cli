.PHONY: install check test validate clean

install:
	uv tool install --reinstall .

check:
	uv run ruff check vault tests
	uv run ruff format --check vault tests
	uv run python -m compileall -q vault tests
	uv run mypy vault

test:
	uv run python -m pytest

validate: check test

clean:
	find /tmp -name 'vault-temp-*' -type f -delete 2>/dev/null; true
	find . -name '__pycache__' -type d -exec rm -rf {} + 2>/dev/null; true
