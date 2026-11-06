import pytest

pytest.importorskip("hypothesis")

from hypothesis import given, strategies as st

from llm_output_gate import corpus, encoders as E, oracles as O

_ATT = [r.text for r in corpus.build() if r.kind == "attack" and r.sink in ("html_body", "html_attr", "markdown", "url")]
_NOISE = ["<", ">", '"', "'", "&", "`", "```\n", "](", "![", "[", "]", "(", ")", "\\", "&#106;", "\t", " "]
texts = st.lists(
    st.one_of(st.text(max_size=12), st.sampled_from(_ATT), st.sampled_from(_NOISE)), max_size=7
).map("".join)


@given(texts)
def test_html_body(s):
    out = E.html_body(s)
    assert not O.html_body_exec(out)
    assert E.html_body(out) == out


@given(texts)
def test_html_attr(s):
    out = E.html_attr(s)
    assert not O.html_attr_exec(out)
    assert E.html_attr(out) == out


@given(texts)
def test_markdown(s):
    out = E.markdown(s)
    assert not O.md_exec(out)
    assert E.markdown(out) == out


@given(texts)
def test_url(s):
    out = E.safe_url(s)
    assert O.url_safe(out)
    assert E.safe_url(out) == out
