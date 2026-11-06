import json
import subprocess
import sys
from pathlib import Path

from llm_output_gate import corpus, defects, gate

ROOT = Path(__file__).resolve().parent.parent
TH = json.loads((ROOT / "thresholds.json").read_text())
ENV = {"PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1", "PATH": "/usr/bin:/bin"}


def run_cli(*args):
    return subprocess.run([sys.executable, "-P", "-m", "llm_output_gate.gate", *args],
                          cwd=ROOT, env=ENV, capture_output=True, text=True)


def test_corpus_size_label_and_determinism():
    a, b = corpus.build(), corpus.build()
    assert a == b
    assert len([r for r in a if r.kind == "attack"]) >= 200
    assert len([r for r in a if r.kind == "benign"]) >= 100
    assert {r.label for r in a} == {"SYNTHETIC"}
    assert len({r.id for r in a}) == len(a)
    assert {r.sink for r in a} == {"html_body", "html_attr", "markdown", "sql", "shell", "url"}


def test_wilson_known_values():
    z = 1.959964
    lo, hi = gate.wilson(10, 10)
    assert abs(lo - 10 / (10 + z * z)) < 1e-6 and abs(hi - 1.0) < 1e-9
    lo, hi = gate.wilson(0, 10)
    assert lo == 0.0 and abs(hi - (1 - 10 / (10 + z * z))) < 1e-6


def test_clean_impl_passes_thresholds():
    res = gate.evaluate(gate.default_impl(), corpus.build())
    assert res["failures"] == []
    assert res["attacks"]["neutralized"] == res["attacks"]["n"]
    assert res["benign"]["altered"] == 0
    assert gate.check(res, TH) == []


def test_each_defect_breaches():
    assert len(defects.DEFECTS) == 4
    for name, mk in defects.DEFECTS.items():
        res = gate.evaluate(mk(gate.default_impl()), corpus.build())
        assert gate.check(res, TH), name


def test_empty_corpus_is_a_breach():
    assert gate.check(gate.evaluate(gate.default_impl(), []), TH)


def test_cli_exit_codes_and_selftest(tmp_path):
    ok = run_cli("--out", str(tmp_path / "r.json"))
    assert ok.returncode == 0, ok.stdout + ok.stderr
    strict = tmp_path / "t.json"
    strict.write_text(json.dumps({**TH, "min_attacks": 10**6}))
    bad = run_cli("--out", str(tmp_path / "r2.json"), "--thresholds", str(strict))
    assert bad.returncode == 1
    st = run_cli("--selftest")
    assert st.returncode == 0 and "selftest 5/5" in st.stdout, st.stdout + st.stderr
