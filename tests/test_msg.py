"""Outlook .msg files: read when the optional package is there, explained when it is not."""

from __future__ import annotations

import sys

import pytest
from msg_builder import make_msg

from phishing_checker import MissingDependencyError, analyze_bytes
from phishing_checker.parser import msg_support_available

HEADERS = (
    "Received: from mail.gcash-verify.invalid (host7.example.net [203.0.113.7]) by "
    "mx.example.com; Thu, 5 Nov 2026 09:14:02 +0800\r\n"
    "Authentication-Results: mx.example.com; spf=fail; dkim=none; dmarc=fail\r\n"
    'From: "GCash Support" <support@gcash-verify.invalid>\r\n'
    "To: reader@example.org\r\n"
    "Subject: Account notice\r\n"
    "Date: Thu, 5 Nov 2026 09:14:00 +0800\r\n"
)


@pytest.fixture
def scam_msg() -> bytes:
    return make_msg(
        headers=HEADERS,
        subject="Account notice",
        body="Enter your MPIN at http://gcash-verify.invalid/login",
        attachments=[("receipt.pdf", b"MZ" + b"\x00" * 126 + b"harmless test text")],
    )


def test_missing_package_says_how_to_install_it(scam_msg, monkeypatch):
    monkeypatch.setitem(sys.modules, "extract_msg", None)  # makes the import fail
    assert msg_support_available() is False
    with pytest.raises(MissingDependencyError, match=r'pip install -e "\.\[msg\]"'):
        analyze_bytes(scam_msg)
    assert issubclass(MissingDependencyError, ValueError)


def test_outlook_file_gets_the_full_check(scam_msg):
    pytest.importorskip("extract_msg")
    report = analyze_bytes(scam_msg, source="mail.msg")
    assert report.email.subject == "Account notice"
    assert report.email.sender.email == "support@gcash-verify.invalid"
    assert report.email.auth.dmarc == "fail"
    assert [link.url for link in report.email.links] == ["http://gcash-verify.invalid/login"]
    assert [a.filename for a in report.email.attachments] == ["receipt.pdf"]
    assert {
        "display_name_spoof",
        "dmarc_fail",
        "credential_request",
        "disguised_program",
        "received_helo_mismatch",
    } <= {flag.id for flag in report.flags}


def test_msg_and_eml_agree(build_eml):
    pytest.importorskip("extract_msg")
    eml = build_eml()
    head, _, body = eml.decode().partition("\n\n")
    headers = head.partition("\nContent-Type")[0].replace("\n", "\r\n") + "\r\n"
    msg = make_msg(headers=headers, subject="Store hours", body=body)
    assert analyze_bytes(msg).score == analyze_bytes(eml).score == 0


@pytest.mark.parametrize("keep", [8, 600, 1600, 2600])
def test_damaged_outlook_file_never_crashes(scam_msg, keep):
    pytest.importorskip("extract_msg")
    try:
        analyze_bytes(scam_msg[:keep])
    except ValueError as error:
        assert "Outlook" in str(error)
