"""Planted defects for --selftest. Each takes an Impl and returns a weakened copy."""
import html
from dataclasses import replace
from functools import partial

from . import encoders as E


def _attr_skips_quotes(impl):
    return replace(impl, html_attr=lambda s: html.escape(s, quote=False))


def _weak_url_ok(u):
    # blacklist on the raw string: no case folding, no whitespace handling, no host check
    scheme = u.split(":", 1)[0] if ":" in u else ""
    return scheme not in {"javascript", "data", "vbscript", "file"}


def _url_allowlist_bypass(impl):
    return replace(
        impl,
        url=lambda s: s if _weak_url_ok(s) else "/",
        markdown=partial(E.markdown, link_ok=_weak_url_ok, img_ok=_weak_url_ok),
    )


def _markdown_image_check_dropped(impl):
    return replace(impl, markdown=partial(E.markdown, check_images=False))


def _sql_string_format(impl):
    def q(conn, template_id, value):
        return conn.execute(E.TEMPLATES[template_id].replace("?", "'%s'" % value)).fetchall()

    return replace(impl, sql_query=q)


DEFECTS = {
    "attr_skips_quotes": _attr_skips_quotes,
    "url_scheme_bypass_case_whitespace": _url_allowlist_bypass,
    "markdown_image_check_dropped": _markdown_image_check_dropped,
    "sql_string_formatting": _sql_string_format,
}
