"""--redact must hide the person, and keep what explains the verdict."""

from __future__ import annotations

import base64
import copy
import json

import pytest
from test_cli import run_cli

from phishing_checker import analyze_bytes, redact_report, to_json, to_markdown

# Invented person. Every form the details take in the email is listed in SECRETS.
MAIL = b"""Return-Path: <bounce+juana.sample=example.net@sender.invalid>
Received: from mail.sender.invalid (unknown [203.0.113.9]) by mx.example.net with ESMTP id A for <juana.sample@example.net>; Thu, 5 Nov 2026 09:14:02 +0800
Authentication-Results: mx.example.net; spf=fail smtp.mailfrom=helper.person@sender.invalid; dkim=none; dmarc=fail
From: "GCash Support" <helper.person@gcash-verify.invalid>
Reply-To: <collector.person@elsewhere.invalid>
To: "Juana Halimbawa" <juana.sample@example.net>
Subject: Juana Halimbawa, your account 000012345678 will be suspended
Date: Thu, 5 Nov 2026 09:14:00 +0800
Content-Type: text/plain; charset="utf-8"

Dear Juana Halimbawa,

Your account 000012345678 will be suspended within 24 hours. We will call 0917 000 0000.
Enter your OTP at http://gcash-verify.invalid/login?email=juana.sample@example.net&n=1
"""
SECRETS = (
    "Juana", "Halimbawa", "juana.sample", "helper.person", "collector.person",
    "000012345678", "0917 000 0000", "09170000000",
)  # fmt: skip
ADDRESS = "juana.sample@example.net"


def assert_private(text: str) -> None:
    lowered = text.lower()
    assert [secret for secret in SECRETS if secret.lower() in lowered] == []


@pytest.fixture
def report():
    return analyze_bytes(MAIL, source="Juana Halimbawa mail.eml")


@pytest.mark.parametrize("lang", ["en", "tl"])
def test_exports_hide_personal_details(lang):
    redacted = analyze_bytes(MAIL, source="Juana Halimbawa.eml", lang=lang, redact=True)
    assert redacted.redacted
    assert_private(to_json(redacted))
    assert_private(to_markdown(redacted))
    assert_private(repr(redacted))  # nothing may be left in fields no report shows today


def test_the_test_itself_would_notice(report):
    plain = to_json(report)
    assert all(secret in plain for secret in ("Juana Halimbawa", "000012345678"))


@pytest.mark.parametrize(
    "token",
    [
        base64.b64encode(ADDRESS.encode()).decode().rstrip("="),
        base64.urlsafe_b64encode(f"to={ADDRESS}".encode()).decode(),
        ADDRESS.encode().hex(),
        ADDRESS.replace("@", "%40"),
        ADDRESS.replace("@", "%2540"),
    ],
    ids=["base64", "base64 with label", "hex", "percent", "percent twice"],
)
def test_addresses_hidden_in_tracking_links(build_eml, token):
    data = build_eml(text=f"Open http://192.0.2.7/track/{token} or http://192.0.2.7/?r={token}")
    plain = to_json(analyze_bytes(data))
    redacted = repr(analyze_bytes(data, redact=True)) + to_json(analyze_bytes(data, redact=True))
    assert token in plain
    assert token not in redacted
    assert "192.0.2.7" in redacted
    assert_private(redacted)


@pytest.mark.parametrize("length", range(60, 200, 7))
def test_details_cut_short_in_the_evidence(length):
    """Evidence is clipped with "...", which can leave half a name or address behind."""
    filler = ("please read this notice " * 20)[:length]
    mail = MAIL.replace(
        b"Enter your OTP at", f"Enter your OTP {filler} {ADDRESS} Juana Halimbawa at".encode()
    )
    text = to_json(analyze_bytes(mail, redact=True))
    assert_private(text)
    assert "juana.sam" not in text
    assert "Halimb" not in text


@pytest.mark.parametrize("header", ['"Dela Cruz, Juan"', "Dela Cruz, Juan"])
def test_last_name_first_headers(header):
    mail = (
        f"From: a@sender.invalid\nTo: {header} <jdc@example.net>\n"
        "Subject: Hello Juan Dela Cruz\n\nDear Juan Dela Cruz, your account will be suspended.\n"
    ).encode()
    text = to_json(analyze_bytes(mail, redact=True))
    assert "Dela Cruz" not in text
    assert "Juan" not in text


def test_result_and_evidence_survive(report):
    redacted = redact_report(report)
    assert (redacted.score, redacted.level) == (report.score, report.level)
    assert [f.id for f in redacted.flags] == [f.id for f in report.flags]
    text = to_json(redacted)
    for kept in ("gcash-verify.invalid", "GCash Support", "203.0.113.9"):
        assert kept in text


def test_original_is_not_changed(report):
    before = copy.deepcopy(report)
    redact_report(report)
    assert report == before


def test_redacting_twice_changes_nothing(report):
    once = redact_report(report)
    assert redact_report(once).to_dict() == once.to_dict()


@pytest.mark.parametrize("arguments", [[], ["--json", "-"], ["--markdown", "-"]])
def test_command_line_output(tmp_path, arguments):
    mail = tmp_path / "mail.eml"
    mail.write_bytes(MAIL)
    result = run_cli(mail, "--redact", *arguments)
    assert result.returncode == 0, result.stderr
    assert_private(result.stdout)
    assert "gcash-verify" in result.stdout
    if "--json" in arguments:
        assert json.loads(result.stdout)["redacted"] is True


def test_saved_files_are_redacted(tmp_path):
    mail, as_json, as_markdown = (tmp_path / n for n in ("mail.eml", "r.json", "r.md"))
    mail.write_bytes(MAIL)
    result = run_cli(mail, "--redact", "--json", as_json, "--markdown", as_markdown)
    assert result.returncode == 0, result.stderr
    assert_private(as_json.read_text(encoding="utf-8"))
    assert_private(as_markdown.read_text(encoding="utf-8"))
