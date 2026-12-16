# SPEC: llm-output-handling-gate

Shows that one encoder or validator per sink neutralizes every attack shape in a seeded synthetic corpus, leaves the benign samples unchanged, and that a gate fails when a planted defect weakens an encoder.

| Claim | Check |
|---|---|
| Unit and property tests for every sink encoder pass | `make test` |
| Each of 7 single-line source edits makes the tests fail | `make mutants` |
| The gate neutralizes 253/253 attacks and alters 0/112 benign outputs at seed 1337 | `make regen` |
| The gate catches 4 planted defects and passes the clean control | `PYTHONPATH=. python3 -P -m llm_output_gate.gate --selftest` |
| Two gate runs give byte-identical results and the hygiene scan finds nothing | `bash scripts/verify.sh` |

Out of scope: real model output, renderers other than the in-repo Markdown rules, SQL engines other than SQLite.
