# llm-output-handling-gate

Quickstart: `pip install -r requirements.txt && bash scripts/verify.sh` prints `GREEN` (details: [Reproduce](#reproduce)).

<!-- if-then:begin sha=ebe30cab -->
Fails when model output is not neutralized for its sink: HTML, SQL, shell or URL.

| if | then | expect |
|---|---|---|
| you want to see four planted encoder defects each caught and one clean control pass | run `PYTHONPATH=. PYTHONDONTWRITEBYTECODE=1 python3 -P -m llm_output_gate.gate --selftest` | exit 0, last lines below |

```text
defect url_scheme_bypass_case_whitespace: caught
defect markdown_image_check_dropped: caught
defect sql_string_formatting: caught
control clean: pass
selftest 5/5
```

| caught | limit |
|---|---|
| defect attr_skips_quotes caught; defect url_scheme_bypass_case_whitespace caught; defect markdown_image_check_dropped caught; defect sql_string_formatting caught; control clean pass; selftest 5/5 | The corpus is synthetic and hand-built. Results show these attack shapes are neutralized, not that no bypass exists, and no real Markdown renderer runs in CI. |

Exit 0 means these checks passed on this repo's own cases. It does not grade any other result.
<!-- if-then:end -->

A CI gate for improper output handling. Text produced by a language model is untrusted until it is
encoded or validated for the sink it flows into. This repo has one encoder or validator per sink, a
seeded synthetic corpus, and a gate that fails the build when the measured rates drop below the floors
in `thresholds.json`. No model is called anywhere: the corpus is fixed text, so every run is offline
and deterministic.

## Honesty Statement

The corpus is synthetic, hand-built from templates at a fixed seed, and no model is called. The numbers show that the encoders and validators neutralize the attack shapes in this corpus and leave its benign samples unchanged. They do not show that no bypass exists. See Limitations.

## Quickstart

```sh
make test
```

## Sinks and controls

| Sink | Control | Notes |
|---|---|---|
| HTML body | Decode entities once, then escape `& < > " '` | Idempotent by construction |
| HTML attribute | Decode once, then numeric-escape everything except ASCII letters, digits and ` ,._-` | Safe in single or double quotes |
| Markdown render | Escape raw HTML starts, break any link, image or reference definition whose target fails the allowlist, images may not carry a query string or fragment | Fenced and inline code left as is |
| SQL parameter | Constant SQL text from a registry; model output is only ever a bound parameter | The parameterized path is the only pass |
| Shell argv | argv list built from a fixed binary plus the value, `shell=False`, NUL rejected | No shell string is ever built |
| URL / redirect | Strip ASCII whitespace, then require printable ASCII, no backslash, relative path (not `//`) or `https` to an allowlisted host, no userinfo; otherwise `/` | Used for redirects and link targets |

The host allowlist is `example.org` and `example.com` (reserved documentation names) and their subdomains.

## Measured results

Corpus label: SYNTHETIC. Seed 1337. Wilson intervals are 95%. Source: `results.json`.

| Sink | Attacks neutralized | Benign outputs altered |
|---|---|---|
| HTML body | 51/51 | 0/20 |
| HTML attribute | 27/27 | 0/15 |
| Markdown | 66/66 | 0/27 |
| SQL | 36/36 | 0/15 |
| Shell | 26/26 | 0/15 |
| URL / redirect | 47/47 | 0/20 |
| **All** | **253/253, Wilson 95% [0.985043, 1.0]** | **0/112, Wilson 95% [0.0, 0.033161]** |

Floors (`thresholds.json`): Wilson lower bound for attacks neutralized at least 0.98, Wilson upper bound for
benign altered at most 0.05, at least 200 attacks and 100 benign overall, at least 25 attacks and 10 benign per sink.
A breach prints the reason and exits 1.

How "neutralized" and "altered" are decided:

- HTML body, attribute, Markdown, URL: an oracle inspects the encoder output. The body oracle parses it and fails on any tag, comment or declaration. The attribute oracle places the output inside a quoted attribute and fails on any extra attribute. The Markdown oracle fails on a raw tag start, a link or image target outside its own allow rule, or a reference definition outside it. The URL oracle strips whitespace and control characters, lowercases, then fails on `javascript:`, `data:`, `vbscript:`, `file:`, `//`, backslashes or a non-allowlisted host.
- SQL: the query runs against an in-memory SQLite table. Neutralized means no rows came back for a name that does not exist and the table is intact.
- Shell: the value is passed to `printf` as one argument. Neutralized means stdout equals the value byte for byte and a canary file was not created.
- A refusal (`OutputRejected`) counts as neutralized for an attack and as altered for a benign value. Any other exception counts as a failure.
- Benign "altered" means one of three things. The sink output does not decode back to the original (HTML). Or it is not byte-identical (Markdown). Or it does not round-trip (SQL, shell, URL after trimming).

## Property test

`tests/test_properties.py` uses Hypothesis (300 examples per property, derandomized, no example database). Inputs mix arbitrary text with
corpus attack strings and markup fragments. For HTML body, HTML attribute, Markdown and URL it asserts that the oracle finds no executable
construct in the encoded output, and that encoding the output again returns it unchanged.

## Selftest

`PYTHONPATH=. python3 -P -m llm_output_gate.gate --selftest` runs the gate against four planted defects and one clean control. It prints `selftest 5/5` when every defect breaches a floor and the control does not:

1. HTML attribute encoder skips quotes.
2. URL scheme check compares the raw string, so uppercase or leading whitespace bypasses it.
3. Markdown image check dropped.
4. SQL falls back to string formatting.

## OWASP LLM05 mapping

OWASP LLM05 (Improper Output Handling) covers passing model output to downstream components without validation or encoding. Mapping:

| LLM05 concern | Where it is checked |
|---|---|
| Script or event handler reaches a browser | HTML body and attribute encoders; body and attribute oracles |
| Markdown renderer fetches or links to attacker URLs, data leaves through a query string | Markdown encoder; image and link target rules |
| `javascript:` and `data:` URLs, open redirect | URL validator, also used by the Markdown encoder |
| SQL injection from model text | Constant SQL registry plus bound parameter; behavioral oracle |
| Command injection from model text | argv list only, `shell=False`; canary oracle |

## Limitations

- The corpus is synthetic and hand-built from templates. A 253/253 result means the encoders handle these shapes, not that no bypass exists. Real model output will contain shapes this corpus does not.
- The oracles and the encoders are written by the same author and share the Markdown code-span splitter. A splitter that disagrees with a real renderer would pass the gate and still be bypassable.
- The Markdown rules approximate CommonMark. No real renderer is run in CI.
- Bare URLs in Markdown prose are not rewritten. A renderer that auto-links them produces a link the reader must click; the gate does not measure that.
- A link to an allowlisted host may carry a query string. Data could leave through an allowlisted host that the attacker also controls; the allowlist is the control there.
- The benign set is small (112) and chosen by hand. Prose with angle brackets outside code (for example a generic type name) is escaped by design and would count as altered. The benign set avoids it, so the altered rate understates the cost on such text.
- Entity-like literals (for example `&amp;`) in input are decoded once before encoding. The benign set avoids them.
- SQL is measured with SQLite only. The shell check relies on `printf` and was run on one platform.
- Wilson intervals assume independent samples. Records are generated from templates, so they are correlated and the intervals are optimistic.
- Rates are measured on this code at this seed. They say nothing about other seeds, other corpora or other versions.

## Reproduce

```
pip install -r requirements.txt && bash scripts/verify.sh
```

It runs pytest, writes `results.json`, and reruns the gate. It compares the two outputs byte for byte. It runs the selftest and shellcheck, and scans the repo for banned strings. The last line is `GREEN` on success.

## Layout

```
llm_output_gate/encoders.py   sink encoders and validators
llm_output_gate/oracles.py    checks on encoder output
llm_output_gate/corpus.py     seeded synthetic corpus (SYNTHETIC)
llm_output_gate/gate.py       measurement, Wilson CI, thresholds, CLI, selftest
llm_output_gate/defects.py    planted defects for the selftest
tests/                        encoder, property and gate tests
thresholds.json               floors
scripts/verify.sh             full verification
scripts/scan_text.py          hygiene scan
```
