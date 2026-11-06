#!/usr/bin/env bash
# Full verification: tests, gate twice (byte-identical results), selftest, shellcheck, hygiene scan.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY="${PYTHON:-python3}"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$ROOT"
cd "$ROOT"

"$PY" -P -m pytest -q
"$PY" -P -m llm_output_gate.gate --out "$ROOT/results.json"

second="$("$PY" -P -m llm_output_gate.gate --out -)"
printf '%s\n' "$second" | cmp - "$ROOT/results.json"
echo "results.json byte-identical across two runs"

"$PY" -P -m llm_output_gate.gate --selftest
shellcheck "$ROOT/scripts/verify.sh"
echo "shellcheck rc 0"
"$PY" -P "$ROOT/scripts/scan_text.py" "$ROOT"

echo GREEN
