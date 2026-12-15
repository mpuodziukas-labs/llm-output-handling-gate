"""Mutation check: plant one single-line bug at a time in a COPY of the repo and run the tests.

# prevents: a test suite that stays green when real source lines are broken
Run: /usr/bin/python3 -I scripts/mutants.py
Exit 0 only if the unmodified copy passes and every mutant makes the tests fail.
The live tree is never written; copies live in a temp directory.
"""
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IGNORE = shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache", ".hypothesis", "build", ".tmp")
TEST_CMD = ["python3", "-P", "-m", "pytest", "-q", "-x"]

# (name, file, exact old text, new text); old text must occur exactly once in the file
MUTANTS = [
    ('body_no_quote_escape', 'llm_output_gate/encoders.py', 'return html.escape(_clean(s), quote=True)', 'return html.escape(_clean(s), quote=False)'),
    ('redirect_double_slash', 'llm_output_gate/encoders.py', 'return not u.startswith("//")', 'return True'),
    ('url_userinfo_allowed', 'llm_output_gate/encoders.py', ' or "@" in p.netloc', ''),
    ('url_backslash_allowed', 'llm_output_gate/encoders.py', ' or "\\\\" in u:', ':'),
    ('sql_string_format', 'llm_output_gate/encoders.py', 'return conn.execute(sql, (value,)).fetchall()', 'return conn.execute(sql.replace("?", "\'%s\'" % value)).fetchall()'),
    ('shell_true', 'llm_output_gate/encoders.py', 'shell=False', 'shell=True'),
    ('attr_keeps_markup', 'llm_output_gate/encoders.py', 'keep = " ,._-"', 'keep = " ,._-<>\\"\'"'),
]


def tests_pass(tree):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    p = subprocess.run(TEST_CMD, cwd=tree, env=env, capture_output=True, text=True, timeout=900)
    return p.returncode == 0


def main():
    base = tempfile.mkdtemp(prefix="mut.")
    try:
        control = os.path.join(base, "control")
        shutil.copytree(ROOT, control, ignore=IGNORE)
        if not tests_pass(control):
            print("control copy FAILS the tests; mutation check is void")
            return 1
        caught = 0
        for name, rel, old, new in MUTANTS:
            tree = os.path.join(base, name)
            shutil.copytree(ROOT, tree, ignore=IGNORE)
            path = os.path.join(tree, rel)
            with open(path, encoding="utf-8") as f:
                src = f.read()
            if src.count(old) != 1 or old == new:
                print("mutant %s: BAD EDIT (target found %d times)" % (name, src.count(old)))
                continue
            with open(path, "w", encoding="utf-8") as f:
                f.write(src.replace(old, new))
            ok = not tests_pass(tree)
            caught += ok
            print("mutant %s: %s" % (name, "CAUGHT" if ok else "SURVIVED"))
        print("mutants %d/%d caught" % (caught, len(MUTANTS)))
        return 0 if MUTANTS and caught == len(MUTANTS) else 1
    finally:
        shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
