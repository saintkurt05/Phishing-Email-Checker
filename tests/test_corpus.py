"""The benchmark emails must be harmless, and must match the script that describes them."""

from __future__ import annotations

import base64
import io
import json
import re
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from mail_safety import body_hosts, header_hosts, is_safe_host, link_targets, load

from phishing_checker.parser import qr_support_available
from scripts import build_corpus

CORPUS_DIR = Path(__file__).resolve().parent / "corpus"
MANIFEST = json.loads((CORPUS_DIR / "manifest.json").read_text(encoding="utf-8"))
FILES = [entry["file"] for entry in MANIFEST]
LABEL = {entry["file"]: entry["label"] for entry in MANIFEST}

# Real companies, as the sender or a plain link of a normal email only.
REAL_SENDERS = ("gcash.com", "bdo.com.ph", "grab.com")
# Anyone can have a Gmail address, so both kinds of email use one that is clearly made up.
MAILBOX_HOSTS = ("gmail.com", "google.com")
# Scammers abuse real hosting sites. These addresses cannot exist there: the form ID is not a
# valid one, and a site name cannot contain an underscore.
IMPOSSIBLE_PAGES = {
    "https://docs.google.com/forms/d/e/SAMPLE-NOT-A-REAL-FORM/viewform",
    "https://sample_not_real.pages.dev/",
}
PNG = re.compile(rb"(Content-Type: image/png;[^\n]*\n(?:[\w-]+:[^\n]*\n)+\n)([A-Za-z0-9+/=\n]+)")


def _under(host: str, names) -> bool:
    return any(host == name or host.endswith("." + name) for name in names)


def test_manifest_matches_folder():
    assert sorted(FILES) == sorted(p.name for p in CORPUS_DIR.glob("*.eml"))
    for entry in MANIFEST:
        assert set(entry) == {"file", "label", "category", "title", "notes"}
        assert all(entry.values())
    labels = list(LABEL.values())
    assert set(labels) == {"phishing", "benign"}
    assert 0.4 <= labels.count("benign") / len(labels) <= 0.6


@pytest.mark.parametrize("name", FILES)
def test_labels_do_not_leak_into_the_emails(name):
    assert re.fullmatch(r"mail_\d\d\.eml", name)
    head = (CORPUS_DIR / name).read_bytes().split(b"\n\n", 1)[0].decode("utf-8")
    assert "X-Synthetic-Sample: yes\n" in head
    assert "X-Synthetic-Note: Made up for testing. Never sent.\n" in head
    assert not re.search(r"(?i)benign|^X-.*(?:phish|scam|legit)", head, re.M)


@pytest.mark.parametrize("name", FILES)
def test_email_is_well_formed(name):
    message = load(CORPUS_DIR / name)
    assert [part.defects for part in message.walk() if part.defects] == []


@pytest.mark.parametrize("name", FILES)
def test_hosts_cannot_lead_anywhere_harmful(name):
    message = load(CORPUS_DIR / name)
    benign = LABEL[name] == "benign"
    senders = MAILBOX_HOSTS + (REAL_SENDERS if benign else ())
    assert [
        h for h in sorted(header_hosts(message)) if not is_safe_host(h) and not _under(h, senders)
    ] == []

    allowed_hosts = {urlsplit(url).hostname for url in IMPOSSIBLE_PAGES}
    for url in link_targets(message):
        host = urlsplit(url).hostname or url
        real_brand_page = benign and _under(host, REAL_SENDERS)
        assert is_safe_host(host) or url in IMPOSSIBLE_PAGES or real_brand_page, url
    for host in body_hosts(message):
        assert is_safe_host(host) or host in allowed_hosts or _under(host, senders), host


@pytest.mark.parametrize("name", FILES)
def test_attachments_are_harmless(name):
    for part in load(CORPUS_DIR / name).walk():
        if not part.get_filename():
            continue
        content = part.get_payload(decode=True)
        filename = part.get_filename()
        assert len(content) < 64_000
        assert content[:4] != b"\x7fELF"
        if content.startswith(b"PK"):
            with zipfile.ZipFile(io.BytesIO(content)) as archive:
                for member in archive.namelist():
                    archive.read(member).decode("ascii")  # words only
        elif content.startswith(b"%PDF"):
            assert not re.search(rb"/(?:JS|JavaScript|Launch|OpenAction|URI|AA)\b", content)
        elif filename.endswith((".html", ".htm")):
            text = content.decode("ascii")
            assert not re.search(r"(?i)https?:|fetch|XMLHttp|import|src\s*=", text)
            for blob in re.findall(r'"([A-Za-z0-9+/=]{24,})"', text):
                assert base64.b64decode(blob) == b"This is harmless test text."
        elif filename.endswith((".png", ".ics")):
            continue
        else:
            # A file signature, zeros, and words that say it is harmless. Nothing could run.
            assert b"armless test text" in content
            assert len(content.replace(b"\x00", b"")) < 120


@pytest.mark.skipif(not qr_support_available(), reason="needs the qr extra")
@pytest.mark.parametrize("name", FILES)
def test_qr_pictures_hold_only_safe_addresses(name):
    from phishing_checker.parser import parse_email

    links = parse_email((CORPUS_DIR / name).read_bytes()).links
    for link in links:
        if link.source == "qr":
            assert is_safe_host(link.domain)


def test_committed_files_match_the_generator():
    built = build_corpus.build()
    assert sorted(built) == sorted([*FILES, "manifest.json"])
    for name, content in built.items():
        # Each QR library version may draw the same address differently, so pictures are left out.
        committed = (CORPUS_DIR / name).read_bytes()
        assert PNG.sub(rb"\1", committed) == PNG.sub(rb"\1", content), name


def test_generator_works_without_the_qr_package(monkeypatch):
    monkeypatch.setattr(build_corpus, "qr_available", lambda: False)
    assert build_corpus.qr_png("http://x.invalid").startswith(b"\x89PNG")
    messages: list = []
    assert build_corpus.main(["--check"], write=messages.append) == 2
    assert "missing" in messages[0]
