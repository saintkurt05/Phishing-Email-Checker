from __future__ import annotations

import pytest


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
