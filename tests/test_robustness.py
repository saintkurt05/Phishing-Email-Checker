"""Hostile files must not stall or crash the checker."""

from __future__ import annotations

import time

import pytest

from phishing_checker import analyze_bytes, to_json, to_markdown

HTML = b"From: A <a@example.com>\nContent-Type: text/html\n\n"
N = 30_000


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(b"From: " + b"a." * N + b" <a@example.com>\n\nx", id="long sender name"),
        pytest.param(HTML + b"<!-- " * N, id="unclosed comments"),
        pytest.param(HTML + b"<a " * N, id="unclosed tags"),
        pytest.param(HTML + b"<a href='" * N, id="unclosed quotes"),
        pytest.param(b"From: a@example.com\n\nhttp://a.example/" + b")" * N, id="brackets"),
        pytest.param(b"From: a@example.com\n\n" + b"verify card " * N, id="repeated keywords"),
    ],
)
def test_hostile_input_finishes_quickly(data: bytes) -> None:
    started = time.monotonic()
    report = analyze_bytes(data)
    to_markdown(report)
    to_json(report)
    assert time.monotonic() - started < 5  # normally well under one second


def test_links_before_an_unclosed_tag_are_still_found() -> None:
    report = analyze_bytes(
        HTML + b'<a href="https://shop.example.com/x">Shop</a> <!-- ok --> 1 < 2'
    )
    assert [link.url for link in report.email.links] == ["https://shop.example.com/x"]
    assert "1 < 2" in report.email.visible_text
