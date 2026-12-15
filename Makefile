# prevents: a repo with no single test, mutation and regen entry point
PYTHON ?= python3
export PYTHONDONTWRITEBYTECODE = 1
export PYTHONPATH = .

.PHONY: test mutants regen

test:
	$(PYTHON) -P -m pytest -q

mutants:
	/usr/bin/python3 -I scripts/mutants.py

regen:
	$(PYTHON) -P -m llm_output_gate.gate --out results.json

.PHONY: selftest
selftest: mutants  ## planted-bug run: every planted bug must be caught
