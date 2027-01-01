from __future__ import annotations

import pytest

from phishing_checker import RiskLevel, analyze_bytes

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


@pytest.mark.parametrize(
    "sentence",
    [
        "Fill in the form with your email and password.",
        "Please fill out your card number below.",
        "Fill up the page with your OTP.",
    ],
)
def test_filling_in_a_secret_is_a_credential_request(flag_ids, sentence):
    assert "credential_request" in flag_ids(text=sentence)


@pytest.mark.parametrize(
    "sentence",
    [
        "Never fill in your password on a page you opened from an email.",
        "Please fill out the survey by Friday.",
        "Fill up the form at the front desk.",
        "Fill in your name and section.",
    ],
)
def test_ordinary_forms_and_advice_are_clean(flag_ids, sentence):
    assert flag_ids(text=sentence) == {}


@pytest.mark.parametrize(
    "flag, sentence",
    [
        ("threat_language", "Na-lock ang iyong GCash account dahil sa kahina-hinalang aktibidad."),
        ("threat_language", "Masususpinde po ang inyong account."),
        ("urgency_language", "I-verify agad ang iyong account sa loob ng 24 oras."),
        ("urgency_language", "I-click agad ang link."),
        ("credential_request", "Ilagay ang iyong MPIN at OTP sa page."),
        ("credential_request", "Paki-send po ng inyong OTP."),
        ("reward_bait", "Nanalo ka ng PHP 20,000 sa aming raffle!"),
        ("reward_bait", "I-claim ang iyong premyo ngayon."),
        ("payment_request", "Magbayad ng PHP 150 na processing fee."),
        ("generic_greeting", "Mahal naming customer,"),
    ],
)
def test_taglish_lures(flag_ids, flag, sentence):
    assert flag in flag_ids(text=sentence)


@pytest.mark.parametrize(
    "text",
    [
        "Magandang umaga po. Paki-submit ng DTR bago mag-5 PM ngayong araw.",
        "Kumusta ka na? Magkita tayo sa Sabado sa bahay ni Lola.",
        "Nanalo ka ba sa laro kagabi? Galing ng team mo!",
        "I-GCash mo na lang sa akin ang PHP 500, hindi naman urgent.",
        "Nasa akin na ang parcel ko, salamat sa pagpapadala.",
        "May pulong po tayo sa Linggo. Libre po ang meryenda.",
        "Huwag ibigay ang iyong OTP o MPIN kahit kanino.",
        "Hindi kami hihingi ng iyong password o PIN.",
    ],
)
def test_everyday_filipino_is_clean(flag_ids, text):
    assert flag_ids(text=text) == {}


@pytest.mark.parametrize(
    "fields",
    [
        '<input type="password" name="p">',
        '<input type="text" name="otp">',
        '<input name="card_number">',
        '<label>Enter your MPIN <input name="x"></label>',
    ],
)
def test_form_that_asks_for_a_secret_is_critical(analyze, fields):
    report = analyze(
        text=None, html=f'<p>Hi</p><form action="https://shop.example.com/x">{fields}</form>'
    )
    assert next(f for f in report.flags if f.id == "credential_form").critical
    assert report.level is RiskLevel.HIGH
    assert not report.has_flag("html_form")
