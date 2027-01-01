from __future__ import annotations

import base64
from typing import Dict, Sequence

import pytest

from phishing_checker import Category, Severity, analyze_bytes

ALL_PASS = {"spf": "pass", "dkim": "pass", "dmarc": "pass"}


def _header(**verdicts: str) -> str:
    merged = {**ALL_PASS, **verdicts}
    return "mx.example.com; " + "; ".join(f"{k}={v}" for k, v in merged.items())


@pytest.mark.parametrize(
    "check, verdict, flag",
    [
        ("spf", "fail", "spf_fail"),
        ("spf", "softfail", "spf_softfail"),
        ("spf", "none", "spf_none"),
        ("dkim", "fail", "dkim_fail"),
        ("dkim", "none", "dkim_none"),
        ("dmarc", "fail", "dmarc_fail"),
        ("dmarc", "none", "dmarc_none"),
    ],
)
def test_each_verdict_raises_only_its_own_flag(analyze, check, verdict, flag):
    report = analyze(auth=[_header(**{check: verdict})])
    assert [f.id for f in report.flags] == [flag]
    assert getattr(report.email.auth, check) == verdict


def test_all_pass_is_clean(analyze):
    report = analyze()
    assert report.flags == []
    assert report.email.auth.to_dict() == {**ALL_PASS, "arc": None, "header_present": True}


def test_missing_header(analyze):
    report = analyze(auth=[])
    assert [f.id for f in report.flags] == ["auth_missing"]
    assert report.email.auth.header_present is False
    assert report.email.auth.spf is None


def test_only_the_topmost_header_is_trusted(flag_ids):
    """A scammer can add a fake 'pass' header below the one your mail server writes."""
    found = flag_ids(auth=[_header(spf="fail", dkim="fail", dmarc="fail"), _header()])
    assert {"spf_fail", "dkim_fail", "dmarc_fail"} <= set(found)
    assert flag_ids(auth=[_header(), _header(spf="fail")]) == {}


def test_verdicts_are_case_insensitive(flag_ids):
    assert "spf_fail" in flag_ids(auth=["mx.example.com; SPF=FAIL; DKIM=Pass; DMARC=Pass"])


def test_folded_header(flag_ids):
    found = flag_ids(
        auth=["mx.example.com;\n\tspf=fail smtp.mailfrom=x.invalid;\n\tdkim=pass;\n\tdmarc=fail"]
    )
    assert {"spf_fail", "dmarc_fail"} <= set(found)
    assert "dkim_fail" not in found


# --- forwarding (ARC) ---

SENDER = "shop.example.com"
ALL_FAIL = "spf=fail; dkim=fail; dmarc=fail"
FAIL_FLAGS = {"spf_fail", "dkim_fail", "dmarc_fail"}


@pytest.fixture
def forwarded(build_eml):
    """A forwarded email: the checks fail, and an ARC chain tells what happened before."""

    def build(
        *,
        receiver: str = f"mx.example.com; {ALL_FAIL}; arc=pass (i=1)",
        sealers: Sequence[str] = ("google.com",),
        original: str = f"spf=pass; dkim=pass header.d={SENDER}; dmarc=pass header.from={SENDER}",
        **parts: object,
    ) -> bytes:
        chain = [
            f"ARC-Seal: i={step}; a=rsa-sha256; cv=none; d={domain}; s=arc; b=U0FNUExF\n"
            for step, domain in enumerate(sealers, start=1)
        ]
        chain.append(f"ARC-Authentication-Results: i=1; mx.google.com; {original}\n")
        return "".join(chain).encode() + build_eml(auth=[receiver], **parts)

    return build


def _flags(data: bytes) -> Dict[str, Severity]:
    flags = analyze_bytes(data).flags
    return {f.id: f.severity for f in flags if f.category is Category.AUTHENTICATION}


def test_trusted_forwarding_clears_the_failures(forwarded):
    report = analyze_bytes(forwarded())
    assert report.email.auth.arc == "pass"
    assert _flags(forwarded()) == {}


def test_every_server_in_the_chain_must_be_known(forwarded):
    assert _flags(forwarded(sealers=["google.com", "microsoft.com"])) == {}
    found = _flags(forwarded(sealers=["google.com", "forward.example.org"]))
    assert set(found) == FAIL_FLAGS
    assert set(found.values()) == {Severity.LOW}


def test_unknown_forwarder_gets_no_benefit_when_a_brand_is_claimed(forwarded):
    data = forwarded(
        sealers=["forward.example.org"],
        original="dmarc=pass header.from=gcash-verify.invalid",
        from_='"GCash" <a@gcash-verify.invalid>',
    )
    found = _flags(data)
    assert FAIL_FLAGS <= set(found)
    assert found["dmarc_fail"] is Severity.HIGH


@pytest.mark.parametrize(
    "changes",
    [
        {"receiver": f"mx.example.com; {ALL_FAIL}"},  # the receiver says nothing about ARC
        {"receiver": f"mx.example.com; {ALL_FAIL}; arc=fail"},
        {"receiver": f"mx.example.com; {ALL_FAIL}; arc=none"},
        {"original": "spf=pass; dmarc=pass header.from=other.invalid"},
        {"original": f"dmarc=fail header.from={SENDER}"},
        {"sealers": []},
    ],
    ids=["silent", "fail", "none", "other sender", "failed before", "no seal"],
)
def test_arc_that_proves_nothing_changes_nothing(forwarded, changes):
    found = _flags(forwarded(**changes))
    assert FAIL_FLAGS <= set(found)
    assert found["dmarc_fail"] is Severity.HIGH


def test_arc_pass_in_a_lower_header_is_ignored(analyze):
    """The sender can add a header that claims arc=pass. Only the top one counts."""
    report = analyze(auth=[f"mx.example.com; {ALL_FAIL}", "mx.example.com; arc=pass; dmarc=pass"])
    assert report.email.auth.arc is None
    assert FAIL_FLAGS <= {f.id for f in report.flags}


@pytest.mark.parametrize("forged", ["arc=pass", "dmarc=pass", "spf=pass"])
def test_encoded_word_cannot_plant_a_verdict(forwarded, forged):
    """An encoded word is the sender's text. Decoding it must not create a new result."""
    encoded = base64.b64encode(f"; {forged} ;".encode()).decode()
    receiver = (
        f"mx.example.com; spf=fail smtp.mailfrom==?utf-8?B?{encoded}?=@x.invalid; "
        "dkim=fail; dmarc=fail"
    )
    data = forwarded(receiver=receiver)
    auth = analyze_bytes(data).email.auth
    assert (auth.spf, auth.dkim, auth.dmarc, auth.arc) == ("fail", "fail", "fail", None)
    assert FAIL_FLAGS <= set(_flags(data))


@pytest.mark.parametrize("forged", ["arc=pass", "dmarc=pass", "spf=pass"])
def test_quoted_text_cannot_plant_a_verdict(forwarded, forged):
    receiver = (
        f'mx.example.com; spf=fail smtp.mailfrom="a; {forged} "@x.invalid; dkim=fail; dmarc=fail'
    )
    data = forwarded(receiver=receiver)
    auth = analyze_bytes(data).email.auth
    assert (auth.spf, auth.dkim, auth.dmarc, auth.arc) == ("fail", "fail", "fail", None)
    assert FAIL_FLAGS <= set(_flags(data))


# --- who signed it ---


def test_signature_of_another_domain_is_flagged_for_a_brand(analyze):
    report = analyze(
        from_='"GCash" <a@gcash-verify.invalid>',
        auth=["mx.example.com; spf=pass; dkim=pass header.d=sender9.invalid; dmarc=none"],
    )
    flag = next(f for f in report.flags if f.id == "dkim_misaligned")
    assert flag.params == {"signer": "sender9.invalid", "sender_domain": "gcash-verify.invalid"}


@pytest.mark.parametrize("signer", ["shop.example.com", "example.com", "mail.shop.example.com"])
def test_own_signature_is_aligned(flag_ids, signer):
    auth = f"mx.example.com; spf=pass; dkim=pass header.d={signer}; dmarc=pass"
    assert flag_ids(auth=[auth]) == {}


def test_mailing_service_signature_with_dmarc_pass_is_fine(flag_ids):
    auth = "mx.example.com; spf=pass; dkim=pass header.d=mailer.example.net; dmarc=pass"
    assert flag_ids(auth=[auth]) == {}


# --- conflicting headers ---


def test_forged_pass_below_a_failure_is_flagged(analyze):
    report = analyze(auth=[_header(spf="fail", dmarc="fail"), _header()])
    flag = next(f for f in report.flags if f.id == "auth_headers_conflict")
    assert len(flag.evidence) == 2


def test_agreeing_headers_do_not_conflict(flag_ids):
    assert "auth_headers_conflict" not in flag_ids(auth=[_header(), _header()])
    failed = _header(spf="fail", dkim="fail", dmarc="fail")
    assert "auth_headers_conflict" not in flag_ids(auth=[failed, failed])
