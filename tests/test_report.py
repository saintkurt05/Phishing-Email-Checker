from __future__ import annotations

import json
import re

import pytest

from phishing_checker import analyze_bytes, defang, to_json, to_markdown


@pytest.fixture
def scam_report(build_eml):
    return analyze_bytes(
        build_eml(
            subject="Notice [click](https://subject.invalid/x)",
            text="Act now: http://bad-page.invalid/login",
            html='<p>Act now</p><a href="http://192.0.2.4/x">https://www.gcash.com/verify</a>',
            attachments=[("waybill.pdf.exe", b"harmless test text")],
        ),
        source="scam.eml",
    )


def test_json_round_trip(scam_report):
    data = json.loads(to_json(scam_report))
    assert data == scam_report.to_dict()
    assert data["source"] == "scam.eml"
    assert data["risk"]["level"] == scam_report.level.value
    assert {f["id"] for f in data["flags"]} == {f.id for f in scam_report.flags}


def test_flags_explain_themselves(scam_report):
    assert scam_report.flags
    for flag in scam_report.flags:
        assert flag.title and flag.explanation and flag.why_it_matters
        assert flag.points > 0


def test_markdown_lists_every_flag(scam_report):
    markdown = to_markdown(scam_report)
    assert scam_report.level.value in markdown
    assert str(scam_report.score) in markdown
    for flag in scam_report.flags:
        assert flag.title in markdown


def _outside_code(markdown: str) -> str:
    """Markdown never turns text inside a code span into a link."""
    return re.sub(r"`[^`\n]*`", "", markdown)


def test_markdown_has_no_live_links_from_the_email(scam_report):
    markdown = to_markdown(scam_report)
    for url in ("http://bad-page.invalid", "http://192.0.2.4"):
        assert url not in markdown
    assert "://" not in _outside_code(markdown)
    assert "](" not in _outside_code(markdown)


def test_backticks_cannot_break_out_of_a_code_span(build_eml):
    raw = build_eml(subject="` [click](https://subject.invalid/x) <img src=x> `")
    markdown = _outside_code(to_markdown(analyze_bytes(raw)))
    assert "](" not in markdown
    assert "<img" not in markdown


def test_clean_markdown(build_eml):
    assert "Low" in to_markdown(analyze_bytes(build_eml()))


@pytest.mark.parametrize(
    "url, expected",
    [
        ("http://bad.site", "hxxp://bad[.]site"),
        ("https://a.bad.invalid/x", "hxxps://a[.]bad[.]invalid/x"),
    ],
)
def test_defang(url, expected):
    assert defang(url) == expected
