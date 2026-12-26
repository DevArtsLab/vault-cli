.PHONY: check

check:
	uv run python -m black --check vault
	uv run python -m compileall -q vault
