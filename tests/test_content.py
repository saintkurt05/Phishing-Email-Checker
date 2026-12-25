from __future__ import annotations

from phishing_checker import analyze_bytes

import pytest

POSITIVE = [
    ("urgency_language", "Act now, this must be done within 24 hours."),
    ("urgency_language", "URGENT: please respond immediately."),
    ("threat_language", "Your account will be suspended."),
    ("threat_language", "Your account has been locked."),
    ("credential_request", "Enter your MPIN and OTP to continue."),
    ("credential_request", "Please confirm your password."),
    ("reward_bait", "Congratulations! You won a cash prize."),
    ("reward_bait", "Claim your prize today."),
    ("payment_request", "Pay the delivery fee of PHP 50."),
    ("generic_greeting", "Dear Customer,"),
    ("generic_greeting", "Dear Valued Client,"),
]


@pytest.mark.parametrize("flag, sentence", POSITIVE)
def test_wording_flags(flag_ids, flag, sentence):
    assert flag in flag_ids(text=sentence)
    assert flag in flag_ids(text=None, html=f"<p>{sentence}</p>")


def test_subject_line_is_checked(flag_ids):
    assert "threat_language" in flag_ids(subject="Your account will be suspended")


@pytest.mark.parametrize(
    "sentence",
    [
        "We will never ask for your OTP.",
        "We will never ask for your password or MPIN.",
        "Never share your OTP with anyone.",
        "Do not share your password.",
    ],
)
def test_safety_advice_is_not_a_credential_request(flag_ids, sentence):
    assert "credential_request" not in flag_ids(text=sentence)


def test_safety_advice_does_not_hide_a_real_request(flag_ids):
    text = "We will never ask for your OTP by phone.\n\nEnter your MPIN on the page to continue."
    assert "credential_request" in flag_ids(text=text)


@pytest.mark.parametrize(
    "text",
    [
        "Hi Sample Reader,\n\nThe meeting moved to Tuesday. See you there.",
        "Dear Sample Reader,\n\nThank you for visiting our store.",
        "The team won the game last night.",
    ],
)
def test_ordinary_text_is_clean(flag_ids, text):
    assert flag_ids(text=text) == {}


def test_html_form(analyze):
    report = analyze(
        text=None,
        html='<p>Hi Sample Reader</p><form action="https://shop.example.com/x"><input name="a"></form>',
    )
    assert report.has_flag("html_form")
    assert report.email.has_form


def test_no_form(flag_ids):
    assert "html_form" not in flag_ids(text=None, html="<p>Fill in the form at the store.</p>")


def test_taglish_threat_is_flagged() -> None:
    report = analyze_bytes(b"From: A <a@example.com>\n\nMa-suspend ang iyong account.")
    assert report.has_flag("threat_language")
