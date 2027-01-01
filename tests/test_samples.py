"""The samples must trigger what they were built to show, and must stay harmless."""

from __future__ import annotations

import json
from email.utils import parsedate_to_datetime

import pytest
from conftest import SAMPLES_DIR
from mail_safety import body_hosts, header_hosts, is_safe_host, load

from phishing_checker import analyze_file

MANIFEST = json.loads((SAMPLES_DIR / "manifest.json").read_text(encoding="utf-8"))
FILES = [entry["file"] for entry in MANIFEST]


def test_manifest_matches_folder():
    assert sorted(FILES) == sorted(p.name for p in SAMPLES_DIR.glob("*.eml"))
    assert len(FILES) == 5
    for entry in MANIFEST:
        assert set(entry) == {"file", "title", "description", "expected_level", "expected_flags"}
        assert entry["title"] and entry["description"]


@pytest.mark.parametrize("entry", MANIFEST, ids=FILES)
def test_expected_result(entry):
    report = analyze_file(SAMPLES_DIR / entry["file"])
    found = {flag.id for flag in report.flags}
    assert report.level.value == entry["expected_level"]
    assert set(entry["expected_flags"]) - found == set()


def test_legitimate_sample_has_no_flags():
    report = analyze_file(SAMPLES_DIR / "05_legitimate_newsletter.eml")
    assert report.flags == []
    assert report.score == 0


@pytest.mark.parametrize("name", FILES)
def test_sample_is_labelled_and_valid(name):
    message = load(SAMPLES_DIR / name)
    assert message["X-Synthetic-Sample"] == "yes"
    assert [part.defects for part in message.walk() if part.defects] == []
    date = parsedate_to_datetime(message["Date"])
    assert date.year == 2026
    assert message["Date"].startswith(date.strftime("%a"))
    for hop in message.get_all("Received", []):
        stamp = hop.rsplit(";", 1)[1].strip()
        assert stamp.startswith(parsedate_to_datetime(stamp).strftime("%a"))


@pytest.mark.parametrize("name", FILES)
def test_sample_uses_only_reserved_names_and_addresses(name):
    message = load(SAMPLES_DIR / name)
    hosts = header_hosts(message) | body_hosts(message)
    assert hosts
    assert [host for host in sorted(hosts) if not is_safe_host(host)] == []


@pytest.mark.parametrize("name", FILES)
def test_sample_attachments_are_plain_harmless_text(name):
    for part in load(SAMPLES_DIR / name).iter_attachments():
        content = part.get_payload(decode=True)
        assert len(content) < 500
        assert b"harmless" in content.lower()
        content.decode("ascii")
        assert b"<script" not in content.lower()
        assert b"<form" not in content.lower()
