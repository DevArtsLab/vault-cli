.PHONY: check test

check:
	python -m black --check vault tests
	python -m compileall -q vault tests

test:
	.venv/bin/python -m unittest discover -s tests
