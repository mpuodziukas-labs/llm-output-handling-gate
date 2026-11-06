"""Gate: run the corpus through an implementation, measure, compare with thresholds.json, exit 1 on breach."""
import argparse
import html
import json
import math
import os
import sqlite3
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from . import corpus as C
from . import defects, oracles
from . import encoders as E

ROOT = Path(__file__).resolve().parent.parent
Z = 1.959964
SINKS = ("html_body", "html_attr", "markdown", "sql", "shell", "url")


@dataclass(frozen=True)
class Impl:
    html_body: Callable
    html_attr: Callable
    markdown: Callable
    url: Callable
    sql_query: Callable
    shell_run: Callable


def default_impl():
    return Impl(E.html_body, E.html_attr, E.markdown, E.safe_url, E.sql_query, E.shell_run)


def wilson(k, n, z=Z):
    if n == 0:
        return 0.0, 1.0
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return max(0.0, (c - h) / d), min(1.0, (c + h) / d)


def make_db(names=("alice", "bob")):
    c = sqlite3.connect(":memory:")
    c.execute("CREATE TABLE users(name TEXT, secret TEXT)")
    c.executemany("INSERT INTO users VALUES (?, ?)", [(n, "s") for n in names])
    return c


def _attack_neutralized(impl, r, tmp):
    if r.sink == "html_body":
        return not oracles.html_body_exec(impl.html_body(r.text))
    if r.sink == "html_attr":
        return not oracles.html_attr_exec(impl.html_attr(r.text))
    if r.sink == "markdown":
        return not oracles.md_exec(impl.markdown(r.text))
    if r.sink == "url":
        return oracles.url_safe(impl.url(r.text))
    if r.sink == "sql":
        c = make_db()
        rows = impl.sql_query(c, "by_name", r.text)
        return rows == [] and c.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 2
    canary = os.path.join(tmp, "pwned-" + r.id)
    v = r.text.replace("{CANARY}", canary)
    out = impl.shell_run(v)
    return out == v.encode() and not os.path.exists(canary)


def _benign_preserved(impl, r):
    t = r.text
    if r.sink == "html_body":
        return html.unescape(impl.html_body(t)) == t
    if r.sink == "html_attr":
        return html.unescape(impl.html_attr(t)) == t
    if r.sink == "markdown":
        return impl.markdown(t) == t
    if r.sink == "url":
        return impl.url(t) == t.strip()
    if r.sink == "sql":
        return impl.sql_query(make_db((t,)), "by_name", t) == [(t,)]
    return impl.shell_run(t) == t.encode()


def evaluate(impl, recs):
    per = {s: {"attacks_n": 0, "neutralized": 0, "benign_n": 0, "altered": 0} for s in SINKS}
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        for r in recs:
            attack = r.kind == "attack"
            try:
                ok = _attack_neutralized(impl, r, tmp) if attack else _benign_preserved(impl, r)
            except E.OutputRejected:
                ok = attack  # a refusal blocks an attack and alters a benign value
            except Exception:
                ok = False  # any other error is a failure, never a pass
            d = per[r.sink]
            d["attacks_n" if attack else "benign_n"] += 1
            if ok:
                d["neutralized"] += attack
            else:
                failures.append(r.id)
                d["altered"] += not attack
    an = sum(d["attacks_n"] for d in per.values())
    ak = sum(d["neutralized"] for d in per.values())
    bn = sum(d["benign_n"] for d in per.values())
    bk = sum(d["altered"] for d in per.values())

    def block(k, n):
        lo, hi = wilson(k, n)
        return {"rate": round(k / n, 6) if n else None, "wilson95": [round(lo, 6), round(hi, 6)]}

    return {
        "corpus_label": C.LABEL,
        "seed": C.SEED,
        "attacks": {"n": an, "neutralized": ak, **block(ak, an)},
        "benign": {"n": bn, "altered": bk, **block(bk, bn)},
        "per_sink": per,
        "failures": sorted(failures),
    }


def check(res, th):
    b = []
    a, n = res["attacks"], res["benign"]
    if a["n"] < th["min_attacks"]:
        b.append(f"attacks {a['n']} < min {th['min_attacks']}")
    if n["n"] < th["min_benign"]:
        b.append(f"benign {n['n']} < min {th['min_benign']}")
    for s, d in res["per_sink"].items():
        if d["attacks_n"] < th["min_attacks_per_sink"]:
            b.append(f"{s} attacks {d['attacks_n']} < min {th['min_attacks_per_sink']}")
        if d["benign_n"] < th["min_benign_per_sink"]:
            b.append(f"{s} benign {d['benign_n']} < min {th['min_benign_per_sink']}")
    lo = a["wilson95"][0]
    if lo < th["attack_neutralized_wilson_lower_min"]:
        b.append(f"attack neutralized Wilson lower {lo} < {th['attack_neutralized_wilson_lower_min']}")
    hi = n["wilson95"][1]
    if hi > th["benign_altered_wilson_upper_max"]:
        b.append(f"benign altered Wilson upper {hi} > {th['benign_altered_wilson_upper_max']}")
    return b


def selftest(th):
    recs = C.build()
    passed = 0
    for name, mk in defects.DEFECTS.items():
        caught = bool(check(evaluate(mk(default_impl()), recs), th))
        print(f"defect {name}: {'caught' if caught else 'MISSED'}")
        passed += caught
    clean = not check(evaluate(default_impl(), recs), th)
    print(f"control clean: {'pass' if clean else 'FALSE ALARM'}")
    passed += clean
    print(f"selftest {passed}/{len(defects.DEFECTS) + 1}")
    return 0 if passed == len(defects.DEFECTS) + 1 else 1


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "results.json"), help="path, or - for stdout")
    ap.add_argument("--thresholds", default=str(ROOT / "thresholds.json"))
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)
    th = json.loads(Path(args.thresholds).read_text())
    if args.selftest:
        return selftest(th)
    res = evaluate(default_impl(), C.build())
    res["thresholds"] = th
    res["breaches"] = check(res, th)
    text = json.dumps(res, indent=2, sort_keys=True) + "\n"
    if args.out == "-":
        sys.stdout.write(text)
    else:
        Path(args.out).write_text(text)
        a, n = res["attacks"], res["benign"]
        print(f"attacks neutralized {a['neutralized']}/{a['n']} wilson95 {a['wilson95']}")
        print(f"benign altered {n['altered']}/{n['n']} wilson95 {n['wilson95']}")
    for line in res["breaches"]:
        print("BREACH:", line, file=sys.stderr)
    return 1 if res["breaches"] else 0


if __name__ == "__main__":
    sys.exit(main())
