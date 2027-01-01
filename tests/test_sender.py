from __future__ import annotations

import pytest

from phishing_checker import RiskLevel

NO_DMARC_PASS = "mx.example.com; spf=pass smtp.mailfrom=other.invalid; dkim=pass; dmarc=none"


@pytest.mark.parametrize(
    "from_",
    ['"GCash Support" <help@random.invalid>', '"BDO Unibank" <x@example.com>'],
)
def test_display_name_spoof(flag_ids, from_):
    assert "display_name_spoof" in flag_ids(from_=from_)


@pytest.mark.parametrize(
    "from_",
    [
        '"GCash" <no-reply@gcash.com>',
        '"BDO" <alerts@mail.bdo.com.ph>',
        '"BPI" <alerts@bpi.com.ph>',
        '"Maya" <hello@maya.ph>',
        '"Mayan Ruins Tours" <news@example.com>',
        '"Subir Sample" <subir@example.com>',
    ],
)
def test_official_or_unrelated_names_are_not_spoofs(flag_ids, from_):
    found = flag_ids(from_=from_)
    assert "display_name_spoof" not in found
    assert "lookalike_sender_domain" not in found


def test_display_name_email_mismatch(flag_ids):
    assert "display_name_email_mismatch" in flag_ids(from_='"help@example.com" <x@other.invalid>')
    assert "display_name_email_mismatch" not in flag_ids(
        from_='"news@shop.example.com" <news@shop.example.com>'
    )


@pytest.mark.parametrize(
    "domain", ["gcash-verify.invalid", "gca5h.invalid", "gcassh.invalid", "secure-bdo.invalid"]
)
def test_lookalike_sender_domain(flag_ids, domain):
    assert "lookalike_sender_domain" in flag_ids(from_=f"Notice <x@{domain}>")


@pytest.mark.parametrize("domain", ["mayan.example.com", "subir.example.org", "example.net"])
def test_words_containing_a_brand_are_not_lookalikes(flag_ids, domain):
    assert "lookalike_sender_domain" not in flag_ids(from_=f"Notice <x@{domain}>")


def test_reply_to_mismatch(flag_ids):
    assert "reply_to_mismatch" in flag_ids(reply_to="<x@elsewhere.invalid>")


@pytest.mark.parametrize("address", ["help@shop.example.com", "help@support.example.com"])
def test_reply_to_same_organisation(flag_ids, address):
    assert "reply_to_mismatch" not in flag_ids(reply_to=f"<{address}>")


def test_reply_to_on_shared_ph_suffix_is_a_mismatch(flag_ids):
    """Two different .com.ph names share a suffix, not an owner."""
    assert "reply_to_mismatch" in flag_ids(from_="BDO <x@bdo.com.ph>", reply_to="<x@bpi.com.ph>")


def test_return_path_mismatch(flag_ids):
    assert "return_path_mismatch" in flag_ids(
        return_path="<bounce@other.invalid>", auth=[NO_DMARC_PASS]
    )


def test_return_path_mismatch_is_fine_when_dmarc_passes(flag_ids):
    assert "return_path_mismatch" not in flag_ids(return_path="<bounce@other.invalid>")


def test_empty_bounce_return_path_is_fine(flag_ids):
    assert "return_path_mismatch" not in flag_ids(return_path="<>", auth=[NO_DMARC_PASS])


def test_received_helo_mismatch(flag_ids):
    hop = "from {} (host9.example.net [203.0.113.9]) by mx.example.com with ESMTP id A; Thu, 5 Nov 2026 09:14:02 +0800"
    assert "received_helo_mismatch" in flag_ids(received=[hop.format("mail.bank.invalid")])
    assert "received_helo_mismatch" not in flag_ids(received=[hop.format("mail.example.net")])


def test_received_no_reverse_dns(flag_ids):
    hop = "from mail.x.invalid (unknown [203.0.113.9]) by mx.example.com with ESMTP id A; Thu, 5 Nov 2026 09:14:02 +0800"
    found = flag_ids(received=[hop])
    assert "received_no_reverse_dns" in found
    assert "received_helo_mismatch" not in found


def _two_hops(newest: str, oldest: str) -> list:
    hop = "from a.example.com (a.example.com [192.0.2.1]) by mx.example.com with ESMTP id A; Thu, 5 Nov 2026 {} "
    return [hop.format(newest).strip(), hop.format(oldest).strip()]


def test_received_time_anomaly(flag_ids):
    assert "received_time_anomaly" in flag_ids(
        received=_two_hops("08:00:00 +0800", "11:00:00 +0800")
    )


@pytest.mark.parametrize(
    "newest, oldest",
    [
        ("09:00:00 +0800", "08:59:00 +0800"),
        ("09:00:00 +0800", "09:10:00 +0800"),  # small clock drift
        ("01:00:00 +0000", "08:59:00 +0800"),  # one minute apart across time zones
    ],
)
def test_normal_hop_times(flag_ids, newest, oldest):
    assert "received_time_anomaly" not in flag_ids(received=_two_hops(newest, oldest))


@pytest.mark.parametrize("from_", [None, ""])
def test_missing_sender(flag_ids, from_):
    assert "missing_sender" in flag_ids(from_=from_)


def test_sender_present(flag_ids):
    assert "missing_sender" not in flag_ids()


# --- free mailboxes and ordinary words ---

GMAIL_PASS = "mx.example.com; spf=pass; dkim=pass header.d=gmail.com; dmarc=pass"


@pytest.mark.parametrize(
    "from_",
    [
        '"BDO Unibank Customer Care" <bdo.care.sample@gmail.com>',
        '"GCash Support" <gcash.sample@yahoo.com>',
        '"Smart Rewards" <smart.sample@outlook.com>',
    ],
)
def test_brand_on_a_free_mailbox(analyze, from_):
    """These pass every technical check, so the name is all there is to go on."""
    report = analyze(from_=from_, return_path=None, auth=[GMAIL_PASS])
    flag = next(f for f in report.flags if f.id == "brand_from_free_mail")
    assert set(flag.params) == {"brand", "domain"}
    assert not report.has_flag("display_name_spoof")  # one fact, one flag
    assert report.level is not RiskLevel.LOW


@pytest.mark.parametrize(
    "name",
    [
        "Maya Santos",
        "Maya",
        "Globe Trotter Club",
        "Smart Living Weekly",
        "Grab Bag Crafts",
        "Around the Globe",
        "Maya Book Club",
    ],
)
def test_names_that_are_ordinary_words(flag_ids, name):
    from_ = f'"{name}" <sample.person@gmail.com>'
    found = flag_ids(from_=from_, return_path=None, auth=[GMAIL_PASS])
    assert "brand_from_free_mail" not in found
    assert "display_name_spoof" not in found


@pytest.mark.parametrize(
    "name", ["Maya Customer Support", "Globe Rewards", "Smart Postpaid Billing"]
)
def test_same_words_beside_a_company_word(flag_ids, name):
    assert "display_name_spoof" in flag_ids(from_=f'"{name}" <x@random.invalid>')


def test_long_delay_between_servers(flag_ids):
    hop = (
        "from a.example.com (a.example.com [192.0.2.1]) by mx.example.com with ESMTP id A; {} "
        "2026 09:00:00 +0800"
    )
    late = [hop.format("Mon, 30 Nov"), hop.format("Thu, 5 Nov")]
    assert "received_time_gap" in flag_ids(received=late)
    usual = [hop.format("Fri, 6 Nov"), hop.format("Thu, 5 Nov")]
    assert "received_time_gap" not in flag_ids(received=usual)
