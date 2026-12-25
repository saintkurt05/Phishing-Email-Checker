"""The samples must trigger what they were built to show, and must stay harmless."""

from __future__ import annotations

import email
import email.policy
import ipaddress
import json
import re
from email.utils import getaddresses, parsedate_to_datetime
from urllib.parse import urlsplit

import pytest

from conftest import SAMPLES_DIR
from phishing_checker import analyze_file

MANIFEST = json.loads((SAMPLES_DIR / "manifest.json").read_text(encoding="utf-8"))
FILES = [entry["file"] for entry in MANIFEST]

SAFE_NAMES = ("invalid", "example.com", "example.org", "example.net")
SAFE_NETWORKS = [
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
]
ANCHOR = re.compile(r"<a\b[^>]*>.*?</a>", re.I | re.S)
HREF = re.compile(r"""\b(?:href|src|action)\s*=\s*["']?([^"'\s>]+)""", re.I)
URL = re.compile(r"""\bhttps?://[^\s"'<>]+""", re.I)
IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
EMAIL = re.compile(r"[\w.+-]+@([\w.-]+\w)")
ADDRESS_HEADERS = ("From", "To", "Cc", "Reply-To", "Return-Path", "Sender")


def _is_safe_host(host: str) -> bool:
    if IPV4.fullmatch(host):
        return any(ipaddress.ip_address(host) in net for net in SAFE_NETWORKS)
    return any(host == name or host.endswith("." + name) for name in SAFE_NAMES)


def _load(name: str) -> email.message.EmailMessage:
    return email.message_from_bytes(
        (SAMPLES_DIR / name).read_bytes(), policy=email.policy.default
    )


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
    message = _load(name)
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
    message = _load(name)
    hosts = set()

    for header in ADDRESS_HEADERS:
        for _, address in getaddresses([str(v) for v in message.get_all(header, [])]):
            hosts.add(address.rpartition("@")[2])
    for header, value in message.items():
        hosts.update(EMAIL.findall(str(value)))
        hosts.update(IPV4.findall(str(value)))
        hosts.update(urlsplit(url).hostname for url in URL.findall(str(value)))
    for hop in message.get_all("Received", []):
        hosts.update(re.findall(r"\b(?:from|by)\s+(\S+)", str(hop)))
        hosts.update(h for h in re.findall(r"\((\S+)\s+\[", str(hop)) if h != "unknown")
    for result in message.get_all("Authentication-Results", []):
        hosts.add(str(result).split(";")[0].strip())
        hosts.update(re.findall(r"(?:smtp\.mailfrom|header\.\w+)=([\w.-]+)", str(result)))

    for part in message.walk():
        if part.get_content_maintype() != "text":
            continue
        body = part.get_content()
        targets = HREF.findall(body)
        # A real brand address may be shown as link text, so only that text is skipped.
        targets += URL.findall(ANCHOR.sub(" ", body))
        hosts.update(urlsplit(url).hostname or url for url in targets)
        hosts.update(EMAIL.findall(body))
        hosts.update(IPV4.findall(body))

    assert hosts
    assert [host for host in sorted(hosts) if not _is_safe_host(host)] == []


@pytest.mark.parametrize("name", FILES)
def test_sample_attachments_are_plain_harmless_text(name):
    for part in _load(name).iter_attachments():
        content = part.get_payload(decode=True)
        assert len(content) < 500
        assert b"harmless" in content.lower()
        content.decode("ascii")
        assert b"<script" not in content.lower()
        assert b"<form" not in content.lower()
