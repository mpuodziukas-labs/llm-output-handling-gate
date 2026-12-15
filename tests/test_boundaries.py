"""Exact-output checks that hold without the property tests (those skip when hypothesis is absent)."""
from llm_output_gate import encoders as E


def test_html_body_escapes_both_quote_kinds():
    assert E.html_body("a\"b'c") == "a&quot;b&#x27;c"


def test_url_rejects_userinfo_and_keeps_plain_https():
    assert E.safe_url("https://user@example.org/x") == "/"
    assert E.safe_url("https://example.org/x") == "https://example.org/x"
