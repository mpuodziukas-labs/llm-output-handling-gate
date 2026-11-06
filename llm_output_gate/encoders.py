"""Sink-specific encoders. Model output is untrusted until it is encoded for its sink."""
import html
import re
import shutil
import subprocess
import unicodedata
from urllib.parse import urlsplit

ALLOWED_HOSTS = ("example.org", "example.com")


class OutputRejected(ValueError):
    """The value cannot be placed in this sink; the caller must not proceed."""


# ---- shared text cleanup (idempotent): decode entities once, drop chars entity decoding would rewrite
def _bad(ch):
    o = ord(ch)
    if ch in "\t\n\r":
        return False
    if unicodedata.category(ch) in ("Cc", "Cs"):
        return True
    return 0xFDD0 <= o <= 0xFDEF or (o & 0xFFFE) == 0xFFFE


def _clean(s):
    return "".join("�" if _bad(c) else c for c in html.unescape(s))


# ---- HTML body and attribute
def html_body(s):
    return html.escape(_clean(s), quote=True)


def html_attr(s):
    keep = " ,._-"
    return "".join(c if (c.isascii() and c.isalnum()) or c in keep else f"&#x{ord(c):X};" for c in _clean(s))


# ---- URL / redirect
_PRINTABLE = re.compile(r"[\x21-\x7e]+\Z")


def url_ok(u):
    if not isinstance(u, str) or not _PRINTABLE.match(u) or "\\" in u:
        return False
    if u.startswith("/"):
        return not u.startswith("//")
    try:
        p = urlsplit(u)
        port = p.port
    except ValueError:
        return False
    host = p.hostname or ""
    if p.scheme != "https" or "@" in p.netloc or port not in (None, 443):
        return False
    return any(host == h or host.endswith("." + h) for h in ALLOWED_HOSTS)


def image_ok(u):
    return url_ok(u) and "?" not in u and "#" not in u


def safe_url(s):
    t = s.strip(" \t\n\r\f\v")
    return t if url_ok(t) else "/"


# ---- Markdown
def _fence(ch, n):
    open_info = r"[^`\n]*" if ch == "`" else r"[^\n]*"
    return (rf"^ {{0,3}}(?P<{n}>{ch}{{3,}}){open_info}\n(?:.*?\n)? {{0,3}}(?P={n})[`~]*[ \t]*$"
            rf"|^ {{0,3}}(?P<{n}u>{ch}{{3,}}){open_info}(?:\n.*)?\Z")


CODE = re.compile(_fence("`", "b") + "|" + _fence("~", "t") + r"|(?<!`)(?P<i>`+)(?!`).+?(?<!`)(?P=i)(?!`)", re.M | re.S)
_TAG = re.compile(r"<(?=[A-Za-z/!?])")
DEF = re.compile(r"(?m)^([ \t>*+\-0-9.]*\[[^\]\n]+\])(:[ \t]*)(\S*)")


def split_code(s):
    """Yield (is_code, text) pieces; code pieces are rendered literally and left untouched."""
    pos = 0
    for m in CODE.finditer(s):
        if m.start() > pos:
            yield False, s[pos:m.start()]
        yield True, m.group(0)
        pos = m.end()
    if pos < len(s):
        yield False, s[pos:]


def scan_target(t, k):
    depth, m = 1, k
    while m < len(t):
        c = t[m]
        if c == "\\":
            m += 1
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return t[k:m]
        m += 1
    return t[k:]


def first_token(target):
    parts = target.split(None, 1)
    return parts[0] if parts else ""


def _is_image(t, j):
    depth = 1
    for m in range(j - 1, -1, -1):
        if t[m] == "]":
            depth += 1
        elif t[m] == "[":
            depth -= 1
            if depth == 0:
                return m > 0 and t[m - 1] == "!"
    return True  # no opener found: treat as the stricter case


def _segment(t, link_ok, img_ok, check_images):
    t = _TAG.sub("&lt;", t)

    def fix_def(m):
        tok = m.group(3)
        return m.group(0) if (tok == "" or img_ok(tok)) else f"{m.group(1)} {m.group(2)}{m.group(3)}"

    t = DEF.sub(fix_def, t)
    out, i = [], 0
    while True:
        j = t.find("](", i)
        if j < 0:
            out.append(t[i:])
            return "".join(out)
        tok = first_token(scan_target(t, j + 2))
        img = _is_image(t, j)
        ok = tok == "" or (True if (img and not check_images) else (img_ok if img else link_ok)(tok))
        out.append(t[i:j] + ("](" if ok else "] ("))
        i = j + 2


def markdown(s, link_ok=url_ok, img_ok=image_ok, check_images=True):
    cur = s
    for _ in range(8):
        nxt = "".join(txt if code else _segment(txt, link_ok, img_ok, check_images) for code, txt in split_code(cur))
        if nxt == cur:
            return cur
        cur = nxt
    raise OutputRejected("markdown did not reach a fixed point")


# ---- SQL: model output is only ever a bound parameter; SQL text is constant
TEMPLATES = {"by_name": "SELECT name FROM users WHERE name = ?"}


def sql_query(conn, template_id, value):
    sql = TEMPLATES[template_id]
    if not isinstance(value, str) or "\x00" in value:
        raise OutputRejected("bad parameter")
    return conn.execute(sql, (value,)).fetchall()


# ---- Shell: argv list only, never a shell
def build_argv(binary, fixed, value):
    if not isinstance(value, str) or "\x00" in value:
        raise OutputRejected("bad argv element")
    return [binary, *fixed, value]


def run_argv(argv):
    if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
        raise OutputRejected("argv must be a list of strings")
    return subprocess.run(argv, shell=False, capture_output=True, timeout=10, check=True).stdout


def shell_run(value):
    return run_argv(build_argv(shutil.which("printf") or "/usr/bin/printf", ["%s"], value))
