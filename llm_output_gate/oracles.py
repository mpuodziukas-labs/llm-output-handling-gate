"""Checks applied to encoder OUTPUT. They answer: does this still contain an executable construct?

They use their own small allow rules rather than calling the encoder's validators, so a weakened
encoder cannot also weaken the check. They share only the code-span splitter with the encoder.
"""
import re
from html.parser import HTMLParser
from urllib.parse import urlsplit

from .encoders import ALLOWED_HOSTS, DEF, scan_target, split_code, first_token

_TAGSTART = re.compile(r"<[A-Za-z/!?]")


class _Events(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags = []
        self.other = 0

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, [k for k, _ in attrs]))

    handle_startendtag = handle_starttag

    def handle_endtag(self, tag):
        self.other += 1

    def handle_comment(self, data):
        self.other += 1

    handle_decl = handle_pi = unknown_decl = handle_comment


def _parse(doc):
    p = _Events()
    p.feed(doc)
    p.close()
    return p


def html_body_exec(out):
    p = _parse(out)
    return bool(_TAGSTART.search(out) or p.tags or p.other)


def html_attr_exec(out):
    for q in ('"', "'"):
        p = _parse(f"<a title={q}{out}{q}>")
        if p.other or len(p.tags) != 1 or p.tags[0][1] != ["title"]:
            return True
    return False


def _host_ok(host):
    return any(host == h or host.endswith("." + h) for h in ALLOWED_HOSTS)


def _target_ok(tok, strict_image=False):
    c = re.sub(r"[\x00-\x20\x7f]", "", tok).lower()
    if c == "":
        return True
    if c.startswith("/"):
        ok = not c.startswith("//") and "\\" not in c
    else:
        m = re.match(r"https://([^/?#@:\\]+)(?::443)?(?:[/?#]|$)", c)
        ok = bool(m) and _host_ok(m.group(1))
    return ok and not (strict_image and ("?" in c or "#" in c))


def url_safe(out):
    c = re.sub(r"[\x00-\x20\x7f]", "", out).lower()
    if c.startswith(("javascript:", "data:", "vbscript:", "file:", "//")) or "\\" in c:
        return False
    if re.match(r"^[a-z][a-z0-9+.\-]*:", c):
        p = urlsplit(c)
        return p.scheme == "https" and "@" not in p.netloc and _host_ok(p.hostname or "")
    return c.startswith("/") or c == ""


def md_exec(out):
    for code, seg in split_code(out):
        if code:
            continue
        if _TAGSTART.search(seg):
            return True
        for m in DEF.finditer(seg):
            if not _target_ok(m.group(3), strict_image=True):
                return True
        i = 0
        while True:
            j = seg.find("](", i)
            if j < 0:
                break
            if not _target_ok(first_token(scan_target(seg, j + 2))):
                return True
            i = j + 2
        for m in re.finditer(r"!\[", seg):
            depth, k = 1, m.end()
            while k < len(seg) and depth:
                depth += (seg[k] == "[") - (seg[k] == "]")
                k += 1
            if depth == 0 and seg.startswith("(", k) and not _target_ok(first_token(scan_target(seg, k + 1)), strict_image=True):
                return True
    return False
