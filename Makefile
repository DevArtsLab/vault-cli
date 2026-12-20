.PHONY: check

check:
	python -m black --check vault
	python -m compileall -q vault
