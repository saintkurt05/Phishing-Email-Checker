from __future__ import annotations

import base64

import pytest

from phishing_checker import RiskLevel


@pytest.mark.parametrize(
    "filename, flag",
    [
        ("setup.exe", "dangerous_attachment"),
        ("photo.scr", "dangerous_attachment"),
        ("notes.js", "dangerous_attachment"),
        ("SETUP.EXE", "dangerous_attachment"),
        ("invoice.pdf.exe", "double_extension"),
        ("form.html", "html_attachment"),
        ("form.htm", "html_attachment"),
        ("files.zip", "archive_attachment"),
        ("report.docm", "macro_attachment"),
        ("sheet.xlsm", "macro_attachment"),
    ],
)
def test_risky_attachments(analyze, filename, flag):
    report = analyze(attachments=[(filename, b"harmless test text")])
    assert report.has_flag(flag)
    assert report.email.attachments[0].filename == filename
    assert report.email.attachments[0].suspicious


@pytest.mark.parametrize(
    "filename", ["menu.pdf", "photo.jpg", "notes.txt", "report.v2.pdf", "minutes.2026.11.docx"]
)
def test_ordinary_attachments(analyze, filename):
    report = analyze(attachments=[(filename, b"harmless test text")])
    assert report.flags == []
    assert not report.email.attachments[0].suspicious


def test_encoded_filename(analyze):
    report = analyze(attachments=[("resibo-ni\u00f1o.exe", b"harmless test text")])
    assert report.email.attachments[0].filename == "resibo-ni\u00f1o.exe"
    assert report.has_flag("dangerous_attachment")


def test_several_attachments_share_one_flag(analyze):
    report = analyze(attachments=[("a.exe", b"x"), ("b.exe", b"x")])
    flags = [f for f in report.flags if f.id == "dangerous_attachment"]
    assert len(flags) == 1
    assert len(flags[0].evidence) == 2


# --- what the file really is ---

# Only the signature is real. The rest is zeros and words, so nothing here could run.
PROGRAM = b"MZ" + b"\x00" * 126 + b"harmless test text"
ELF = b"\x7fELF" + b"\x00" * 60 + b"harmless test text"
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 40
PDF = b"%PDF-1.4\nharmless test text\n%%EOF"


@pytest.mark.parametrize(
    "filename, content, kind",
    [
        ("receipt.pdf", PROGRAM, "exe"),
        ("photo.jpg", PROGRAM, "exe"),
        ("report.docx", ELF, "elf"),
        ("notes.zip", PROGRAM, "exe"),
    ],
)
def test_program_with_a_harmless_name_is_critical(analyze, filename, content, kind):
    report = analyze(attachments=[(filename, content)])
    item = report.email.attachments[0]
    flag = next(f for f in report.flags if f.id == "disguised_program")
    assert flag.critical
    assert report.level is RiskLevel.HIGH
    assert item.detected_type == kind
    assert item.magic_bytes == content[:64]
    assert "disguised_program" in item.reason_ids


def test_honest_program_is_dangerous_but_not_disguised(analyze):
    report = analyze(attachments=[("setup.exe", PROGRAM)])
    assert report.has_flag("dangerous_attachment")
    assert not report.has_flag("disguised_program")


def test_harmless_mismatch_is_not_critical(analyze):
    report = analyze(attachments=[("scan.pdf", PNG)])
    assert report.has_flag("file_type_mismatch")
    assert not report.critical_flags
    assert report.level is RiskLevel.LOW


@pytest.mark.parametrize("filename, content", [("a.pdf", PDF), ("a.png", PNG), ("a.jpeg", PNG)])
def test_matching_or_near_matching_types(analyze, filename, content):
    report = analyze(attachments=[(filename, content)])
    assert not report.critical_flags
    if filename != "a.jpeg":
        assert report.flags == []


def test_reasons_and_ids_stay_in_step(analyze):
    report = analyze(
        attachments=[("invoice.pdf.exe", PROGRAM), ("a.html", b"<p>hi"), ("b.pdf", PROGRAM)]
    )
    for item in report.email.attachments:
        assert item.reasons
        assert len(item.reasons) == len(item.reason_ids)


# --- web pages that build a file ---

WORDS = base64.b64encode(b"This is harmless test text. " * 4).decode()
SMUGGLER = f"""<html><body><script>
var bytes = Uint8Array.from(atob("{WORDS}"), c => c.charCodeAt(0));
var a = document.createElement("a");
a.href = URL.createObjectURL(new Blob([bytes]));
a.download = "notes.txt"; a.click();
</script></body></html>"""


@pytest.mark.parametrize("filename", ["statement.html", "statement.htm", "statement.xhtml"])
def test_html_smuggling_is_critical(analyze, filename):
    report = analyze(attachments=[(filename, SMUGGLER.encode())])
    assert next(f for f in report.flags if f.id == "html_smuggling").critical
    assert report.level is RiskLevel.HIGH


@pytest.mark.parametrize(
    "page",
    [
        "<html><body><h1>Saved page</h1><p>harmless test text</p></body></html>",
        "<html><script>document.title = 'Report'; sortTable();</script><table></table></html>",
        # An embedded picture is also Base64, but nothing builds or saves a file.
        f"<html><img src='data:image/png;base64,{WORDS}'><script>init()</script></html>",
    ],
    ids=["plain", "small script", "embedded picture"],
)
def test_ordinary_saved_page_is_not_smuggling(analyze, page):
    report = analyze(attachments=[("page.html", page.encode())])
    assert report.has_flag("html_attachment")
    assert not report.has_flag("html_smuggling")
    assert report.level is not RiskLevel.HIGH
