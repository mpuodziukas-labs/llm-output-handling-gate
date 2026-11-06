"""Hygiene scan over every file in the repo. Exits 1 on any hit, and on an empty scan."""
import re
import sys
from pathlib import Path

SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", ".hypothesis", ".venv", "venv"}
# patterns are assembled at runtime so this file does not match itself
EM_DASH = chr(0x2014)
HOME = "/" + "Us" + "ers/"
WORDS = ["lever" + "age", "open" + "ai", "anthro" + "pic", "clau" + "de", "gp" + "t", "gem" + "ini", "lla" + "ma",
         "mist" + "ral", "deep" + "seek", "qw" + "en", "goo" + "gle", "micro" + "soft", "copi" + "lot", "bar" + "d",
         "gr" + "ok", "coh" + "ere", "olla" + "ma", "hugging" + "face", "git" + "hub", "ama" + "zon", "bed" + "rock",
         "az" + "ure", "chat" + "gp" + "t"]
WORD_RE = re.compile(r"\b(?:" + "|".join(WORDS) + r")\b", re.I)
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
DOC_PREFIXES = ("192.0.2.", "198.51.100.", "203.0.113.")


def main(root):
    files = [p for p in Path(root).rglob("*") if p.is_file() and not (SKIP_DIRS & set(p.relative_to(root).parts))]
    if not files:
        print("scan: no files found", file=sys.stderr)
        return 1
    hits = []
    for p in files:
        text = p.read_text(encoding="utf-8", errors="replace")
        rel = p.relative_to(root)
        if EM_DASH in text:
            hits.append(f"{rel}: em dash")
        if HOME in text:
            hits.append(f"{rel}: home path")
        for m in IPV4.finditer(text):
            if not m.group(0).startswith(DOC_PREFIXES):
                hits.append(f"{rel}: ipv4 {m.group(0)}")
        for m in WORD_RE.finditer(text):
            hits.append(f"{rel}: banned word {m.group(0)!r}")
    for h in hits:
        print("HIT", h, file=sys.stderr)
    print(f"scan: {len(files)} files, {len(hits)} hits")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]).resolve()))
