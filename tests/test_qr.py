"""Links hidden in QR code pictures. Without the optional package they are skipped quietly."""

from __future__ import annotations

import sys

import pytest

from phishing_checker import RiskLevel, analyze_bytes
from phishing_checker.parser import qr_support_available
from scripts.build_corpus import png, qr_png

BAD_LINK = "http://gcash-verify.invalid/login"
OWN_LINK = "https://shop.example.com/menu"


@pytest.fixture
def needs_qr() -> None:
    pytest.importorskip("zxingcpp")
    pytest.importorskip("PIL")


def test_link_in_a_qr_code_is_read_and_judged(analyze, needs_qr):
    report = analyze(attachments=[("code.png", qr_png(BAD_LINK))])
    link = next(item for item in report.email.links if item.source == "qr")
    assert link.url == BAD_LINK
    assert link.found_in == "code.png"
    assert {"qr_code_link", "lookalike_domain", "insecure_http"} <= {f.id for f in report.flags}
    assert report.level is not RiskLevel.LOW
    assert report.to_dict()["links"][0]["found_in"] == "code.png"


def test_qr_code_to_the_senders_own_site_is_not_alarming(analyze, needs_qr):
    report = analyze(attachments=[("code.png", qr_png(OWN_LINK))])
    assert report.level is RiskLevel.LOW
    assert not report.critical_flags


@pytest.mark.parametrize("text", ["WIFI:T:WPA;S:Cafe;P:sample;;", "Table number 12"])
def test_qr_codes_without_a_link_are_ignored(analyze, needs_qr, text):
    report = analyze(attachments=[("code.png", qr_png(text))])
    assert report.email.links == []
    assert report.flags == []


def test_picture_without_a_qr_code(analyze, needs_qr):
    assert analyze(attachments=[("a.png", png([[False] * 40] * 40))]).flags == []


@pytest.mark.parametrize("cut", [20, 60, 300])
def test_damaged_picture_does_not_stop_the_check(analyze, needs_qr, cut):
    assert analyze(attachments=[("a.png", qr_png(BAD_LINK)[:cut])]).email.links == []


@pytest.mark.parametrize("package", ["zxingcpp", "PIL"])
def test_missing_package_is_not_an_error(build_eml, monkeypatch, package):
    picture = qr_png(BAD_LINK)
    monkeypatch.setitem(sys.modules, package, None)  # makes the import fail
    assert qr_support_available() is False
    report = analyze_bytes(build_eml(attachments=[("code.png", picture)]))
    assert report.email.links == []
    assert [a.filename for a in report.email.attachments] == ["code.png"]
