from __future__ import annotations

import time

import pytest

from phishing_checker import analyze_bytes, analyze_file


def test_reads_basic_headers(analyze):
    email = analyze(reply_to="<help@example.com>").email
    assert email.subject == "Store hours"
    assert email.sender.display_name == "Sample Shop"
    assert email.sender.email == "news@shop.example.com"
    assert email.sender.domain == "shop.example.com"
    assert email.reply_to.email == "help@example.com"
    assert email.return_path.email == "news@shop.example.com"


def test_reads_received_hops_newest_first(analyze):
    hops = analyze(
        received=[
            "from a.example.com (a.example.com [192.0.2.1]) by mx.example.com with ESMTP id B; Thu, 5 Nov 2026 09:14:02 +0800",
            "from b.example.com (b.example.com [192.0.2.2]) by a.example.com with ESMTP id A; Thu, 5 Nov 2026 09:14:01 +0800",
        ]
    ).email.received
    assert [hop.ip for hop in hops] == ["192.0.2.1", "192.0.2.2"]
    assert hops[0].helo == "a.example.com"
    assert hops[0].reverse_dns == "a.example.com"
    assert hops[0].timestamp is not None
    assert hops[0].timestamp > hops[1].timestamp


def test_multipart_bodies_and_attachment(analyze):
    email = analyze(
        text="plain words", html="<p>html words</p>", attachments=[("notes.txt", b"hello")]
    ).email
    assert "plain words" in email.text_body
    assert "html words" in email.html_body
    assert "html words" in email.visible_text
    assert [(a.filename, a.size) for a in email.attachments] == [("notes.txt", 5)]


def test_decodes_encoded_headers(analyze):
    email = analyze(
        subject="=?utf-8?B?S3VtdXN0YSDigrE1MA==?=",
        from_="=?utf-8?Q?Pe=C3=B1a_Shop?= <news@shop.example.com>",
    ).email
    assert email.subject == "Kumusta \u20b150"
    assert email.sender.display_name == "Pe\u00f1a Shop"


def test_html_entities_are_decoded(analyze):
    email = analyze(
        text=None,
        html='<p>Fish &amp; chips</p><a href="https://shop.example.com/?a=1&amp;b=2">Menu</a>',
    ).email
    assert "Fish & chips" in email.visible_text
    assert [link.url for link in email.links] == ["https://shop.example.com/?a=1&b=2"]
    assert email.links[0].text == "Menu"
    assert email.links[0].source == "html"


def test_script_and_style_are_not_visible_text(analyze):
    email = analyze(
        text=None, html="<style>p{color:red}</style><script>var hidden=1;</script><p>Hello</p>"
    ).email
    assert "Hello" in email.visible_text
    assert "color:red" not in email.visible_text
    assert "hidden" not in email.visible_text


@pytest.mark.parametrize(
    "sentence",
    [
        "See https://shop.example.com/a.",
        "See (https://shop.example.com/a)",
        "See https://shop.example.com/a, then reply",
        "See <https://shop.example.com/a>",
        "Did you see https://shop.example.com/a?",
        "Look: https://shop.example.com/a!",
    ],
)
def test_plain_text_links_drop_trailing_punctuation(analyze, sentence):
    links = analyze(text=sentence).email.links
    assert [link.url for link in links] == ["https://shop.example.com/a"]
    assert links[0].domain == "shop.example.com"
    assert links[0].source == "text"


def test_non_utf8_charset():
    raw = (
        b"From: news@shop.example.com\nSubject: x\nMIME-Version: 1.0\n"
        b'Content-Type: text/plain; charset="iso-8859-1"\nContent-Transfer-Encoding: 8bit\n\n'
        b"Se\xf1or\n"
    )
    assert "Se\u00f1or" in analyze_bytes(raw).email.visible_text


def test_unknown_charset_does_not_crash():
    raw = b"From: a@example.com\nContent-Type: text/plain; charset=not-a-charset\n\nHello there\n"
    assert "Hello" in analyze_bytes(raw).email.visible_text


def test_nested_multipart():
    raw = b"""From: news@shop.example.com
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="outer"

--outer
Content-Type: multipart/alternative; boundary="inner"

--inner
Content-Type: text/plain

nested plain
--inner
Content-Type: text/html

<p>nested html</p>
--inner--
--outer
Content-Type: application/zip; name="files.zip"
Content-Disposition: attachment; filename="files.zip"

x
--outer--
"""
    email = analyze_bytes(raw).email
    assert "nested plain" in email.visible_text
    assert "nested html" in email.visible_text
    assert [a.filename for a in email.attachments] == ["files.zip"]


@pytest.mark.parametrize(
    "raw",
    [
        b"this is not an email",
        b"\x00\xff\xfe\x80 random bytes",
        b"From: \nSubject: \n\n",
        b"From: <<<>>> bad @@ address\n\nhi",
        b"Received: nonsense\nAuthentication-Results: ;;;===\nFrom: a@example.com\n\nhi",
        b"Received: from x by y; not a date\nDate: yesterday\nFrom: a@example.com\n\nhi",
        b"Content-Type: multipart/mixed; boundary=missing\nFrom: a@example.com\n\nno parts",
        b"Content-Transfer-Encoding: base64\nFrom: a@example.com\n\n!!!not base64!!!",
        b"Subject: =?utf-8?B?broken\nFrom: =?bad?Q?x?= <a@example.com>\n\nhi",
        b"From: a@example.com\nContent-Type: text/html\n\n<a href='http://[bad'>x</a><p",
        b"From: a@example.com\n\nhttp://[::1 http:// https://host.invalid:99999999/x",
    ],
)
def test_malformed_mail_never_raises(raw):
    report = analyze_bytes(raw)
    assert 0 <= report.score <= 100


def test_empty_input_is_an_error():
    with pytest.raises(ValueError):
        analyze_bytes(b"")


def test_analyze_file_matches_analyze_bytes(tmp_path, build_eml):
    path = tmp_path / "mail.eml"
    path.write_bytes(build_eml(text="Act now! http://192.0.2.9/x"))
    from_file = analyze_file(path)
    from_bytes = analyze_bytes(path.read_bytes())
    assert from_file.score == from_bytes.score
    assert [f.id for f in from_file.flags] == [f.id for f in from_bytes.flags]


def test_crlf_and_lf_give_the_same_result(build_eml):
    raw = build_eml(text="Act now! http://192.0.2.9/x")
    crlf = raw.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    assert analyze_bytes(raw).score == analyze_bytes(crlf).score


def test_broken_html_does_not_stall_the_checker(build_eml):
    """Unclosed tags made parsing time grow with the square of the email's size."""
    raw = build_eml(text=None, html="<a " * 8000)
    started = time.perf_counter()
    analyze_bytes(raw)
    assert time.perf_counter() - started < 2
