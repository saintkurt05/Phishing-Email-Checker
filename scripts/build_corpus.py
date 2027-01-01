"""Rebuild the labelled test emails in tests/corpus.

Everything here is made up. Scam links use .invalid names, documentation IP addresses, or paths
on real hosting sites that cannot exist. Attachments are harmless bytes.

    python scripts/build_corpus.py           write the files
    python scripts/build_corpus.py --check   only report files that differ
"""

from __future__ import annotations

import argparse
import base64
import io
import json
import struct
import sys
import textwrap
import zipfile
import zlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

CORPUS_DIR = Path(__file__).resolve().parent.parent / "tests" / "corpus"
MANILA = timezone(timedelta(hours=8))
READER = "Sample Reader <reader@example.net>"
RECEIVER = "mx.example.net"
DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
XLSM = "application/vnd.ms-excel.sheet.macroEnabled.12"


@dataclass
class Part:
    """One attachment or inline image."""

    name: str
    mime: str
    content: bytes
    content_id: str = ""


@dataclass
class Mail:
    label: str  # "phishing" or "benign"
    category: str
    title: str
    notes: str
    sender: str
    subject: str
    when: Tuple[int, int, int, int]  # month, day, hour, minute of 2026, Manila time
    return_path: str
    host: str  # what the sending server calls itself
    auth: str
    text: str = ""
    html: str = ""
    ip: str = "192.0.2.25"
    reverse_dns: Optional[str] = None  # None = same as host, "" = none registered
    reply_to: str = ""
    to: str = READER
    extra: Sequence[Tuple[str, str]] = ()
    earlier_hops: Sequence[str] = ()
    parts: Sequence[Part] = ()


# --- building blocks -------------------------------------------------------------------------


def auth(spf: str, mailfrom: str, dkim: str, signer: str, dmarc: str, domain: str) -> str:
    signed = f"dkim={dkim} header.d={signer}" if signer else f"dkim={dkim}"
    return f"spf={spf} smtp.mailfrom={mailfrom}; {signed}; dmarc={dmarc} header.from={domain}"


def all_pass(domain: str) -> str:
    return auth("pass", domain, "pass", domain, "pass", domain)


def pdf(line: str) -> bytes:
    """A one-page PDF with a single line of text and nothing active in it."""
    stream = f"BT /F1 12 Tf 72 720 Td ({line}) Tj ET"
    objects = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
        "/Resources << /Font << /F1 5 0 R >> >> >>",
        f"<< /Length {len(stream)} >>\nstream\n{stream}\nendstream",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out = "%PDF-1.4\n"
    offsets = []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n{body}\nendobj\n"
    start = len(out)
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n"
    out += "".join(f"{offset:010d} 00000 n \n" for offset in offsets)
    out += f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n"
    return out.encode("ascii")


def zipped(files: Dict[str, str]) -> bytes:
    """A zip with a fixed date and no compression, so the bytes never change."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        for name, content in files.items():
            info = zipfile.ZipInfo(name, date_time=(2026, 11, 1, 8, 0, 0))
            info.create_system = 3
            archive.writestr(info, content)
    return buffer.getvalue()


def office(main: str, line: str, extra: Optional[Dict[str, str]] = None) -> bytes:
    """Just enough of an Office file to be recognised as one. The content is plain text."""
    files = {
        "[Content_Types].xml": '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org'
        '/package/2006/content-types"/>',
        "_rels/.rels": '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org'
        '/package/2006/relationships"/>',
        main: f"<document>{line}</document>",
    }
    files.update(extra or {})
    return zipped(files)


def _png_chunk(kind: bytes, data: bytes) -> bytes:
    checksum = zlib.crc32(kind + data)
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", checksum)


def png(rows: Sequence[Sequence[bool]], scale: int = 1, border: int = 0) -> bytes:
    """A black and white PNG; True is black. Stored without compression to stay repeatable."""
    width = (len(rows[0]) + 2 * border) * scale
    lines: List[bytes] = []
    blank = bytes([255] * width)
    for row in rows:
        cells = [False] * border + list(row) + [False] * border
        line = b"".join(bytes([0 if dark else 255] * scale) for dark in cells)
        lines += [line] * scale
    lines = [blank] * (border * scale) + lines + [blank] * (border * scale)
    raw = b"".join(b"\x00" + line for line in lines)
    header = struct.pack(">IIBBBBB", width, len(lines), 8, 0, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", header)
        + _png_chunk(b"IDAT", zlib.compress(raw, 0))
        + _png_chunk(b"IEND", b"")
    )


def qr_available() -> bool:
    try:
        import zxingcpp  # noqa: F401
    except ImportError:
        return False
    return True


def qr_png(url: str) -> bytes:
    """A QR code for the address, or a plain square when the QR package is missing."""
    if not qr_available():
        return png([[True] * 8] * 8, scale=8, border=4)
    import zxingcpp

    image = zxingcpp.write_barcode(zxingcpp.BarcodeFormat.QRCode, url, 0, 0, 0)
    return png([[cell < 128 for cell in row] for row in memoryview(image).tolist()], 6, 4)


def page(body: str) -> str:
    return f"<html><body>\n{textwrap.dedent(body).strip()}\n</body></html>\n"


def render(mail: Mail, number: int) -> bytes:
    """Write the message by hand: the email package folds headers differently per version."""
    month, day, hour, minute = mail.when
    sent = datetime(2026, month, day, hour, minute, tzinfo=MANILA)
    stamp = "%a, %d %b %Y %H:%M:%S +0800"
    arrived = (sent + timedelta(seconds=3)).strftime(stamp)
    domain = mail.sender.rpartition("@")[2].strip(">")
    registered = mail.host if mail.reverse_dns is None else mail.reverse_dns or "unknown"
    headers = [
        ("Return-Path", mail.return_path),
        (
            "Received",
            f"from {mail.host} ({registered} [{mail.ip}]) by {RECEIVER} with ESMTPS "
            f"id MAIL{number:02d}; {arrived}",
        ),
        ("Authentication-Results", f"{RECEIVER}; {mail.auth}"),
        *[("Received", hop) for hop in mail.earlier_hops],
        ("From", mail.sender),
        *([("Reply-To", mail.reply_to)] if mail.reply_to else []),
        ("To", mail.to),
        ("Subject", mail.subject),
        ("Date", sent.strftime(stamp)),
        ("Message-ID", f"<{sent:%Y%m%d%H%M}.{number:02d}@{domain}>"),
        *mail.extra,
        ("X-Synthetic-Sample", "yes"),
        ("X-Synthetic-Note", "Made up for testing. Never sent."),
        ("MIME-Version", "1.0"),
    ]
    text = textwrap.dedent(mail.text).strip() + "\n" if mail.text else ""
    bodies = [(kind, body) for kind, body in (("plain", text), ("html", mail.html)) if body]
    plain_encoding = "Content-Transfer-Encoding: 8bit"
    blocks = [
        f'Content-Type: text/{kind}; charset="utf-8"\n{plain_encoding}\n\n{body}'
        for kind, body in bodies
    ]

    def wrap(subtype: str, boundary: str, children: Sequence[str]) -> str:
        inner = "".join(f"--{boundary}\n{child}" for child in children)
        return (
            f'Content-Type: multipart/{subtype}; boundary="{boundary}"\n\n{inner}--{boundary}--\n'
        )

    content = blocks[0] if len(blocks) == 1 else wrap("alternative", f"alt{number:02d}", blocks)
    if mail.parts:
        files = []
        for part in mail.parts:
            encoded = "\n".join(textwrap.wrap(base64.b64encode(part.content).decode("ascii"), 76))
            where = (
                f"Content-ID: <{part.content_id}>\nContent-Disposition: inline"
                if part.content_id
                else "Content-Disposition: attachment"
            )
            files.append(
                f'Content-Type: {part.mime}; name="{part.name}"\n'
                f'{where}; filename="{part.name}"\n'
                f"Content-Transfer-Encoding: base64\n\n{encoded}\n"
            )
        related = all(part.content_id for part in mail.parts)
        content = wrap("related" if related else "mixed", f"mix{number:02d}", [content, *files])
    head = "".join(f"{name}: {value}\n" for name, value in headers)
    return (head + content).encode("utf-8")


# --- the emails ------------------------------------------------------------------------------

SMUGGLING_PAGE = """<!doctype html>
<html><head><title>Statement</title></head><body>
<p>Your statement is being prepared. Please wait.</p>
<script>
// Test file. The data below is the words "This is harmless test text."
var data = "VGhpcyBpcyBoYXJtbGVzcyB0ZXN0IHRleHQu";
var bytes = Uint8Array.from(atob(data), function (c) { return c.charCodeAt(0); });
var file = new Blob([bytes], { type: "application/octet-stream" });
var link = document.createElement("a");
link.href = URL.createObjectURL(file);
link.download = "statement.txt";
link.click();
</script>
</body></html>
"""

SAVED_PAGE = """<!doctype html>
<html><head><title>Branch sales, October</title>
<style>table { border-collapse: collapse } td, th { border: 1px solid #999; padding: 4px }</style>
<script>
document.addEventListener("DOMContentLoaded", function () {
  document.getElementById("rows").textContent = document.querySelectorAll("tbody tr").length;
});
</script></head><body>
<h1>Branch sales, October</h1>
<table><thead><tr><th>Branch</th><th>Sales</th></tr></thead>
<tbody><tr><td>North</td><td>120</td></tr><tr><td>South</td><td>98</td></tr></tbody></table>
<p>Rows: <span id="rows"></span></p>
</body></html>
"""

INVITE = """BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//Example Calendar//EN
METHOD:REQUEST
BEGIN:VEVENT
UID:planning-2027@office.example.com
DTSTAMP:20261123T010000Z
DTSTART:20261126T060000Z
DTEND:20261126T070000Z
SUMMARY:Year-end planning
LOCATION:Meeting Room 2
ORGANIZER;CN=Liza Halimbawa:mailto:liza@office.example.com
ATTENDEE;CN=Sample Reader:mailto:reader@example.net
END:VEVENT
END:VCALENDAR
"""


def fake_program() -> bytes:
    """Only the two letters every Windows program starts with, then padding and words."""
    return b"MZ" + b"\x00" * 126 + b"This is harmless test text, not a program." + b"\x00" * 64


def phishing_mails() -> List[Mail]:
    return [
        Mail(
            "phishing",
            "business email compromise",
            "Overdue invoice with a program named like a PDF",
            "Passes SPF, DKIM and DMARC because the scammer owns the domain.",
            '"Marites Halimbawa" <accounts@northpoint-trading.invalid>',
            "Invoice 20418 for October",
            (11, 9, 10, 12),
            "<accounts@northpoint-trading.invalid>",
            "mail.northpoint-trading.invalid",
            all_pass("northpoint-trading.invalid"),
            """
            Good morning,

            Please see attached invoice 20418 for the October delivery. Kindly confirm
            once this is scheduled for payment.

            Regards,
            Marites Halimbawa
            Accounts Receivable
            """,
            parts=[
                Part(
                    "invoice.pdf.exe",
                    "application/octet-stream",
                    b"This is harmless test text, not a program.\n",
                )
            ],
        ),
        Mail(
            "phishing",
            "business email compromise",
            "Price list workbook with macros",
            "Passes every authentication check. Only the attachment type stands out.",
            '"Ramon Kunwari" <ramon@delmonte-supplies.invalid>',
            "Re: Updated price list",
            (11, 11, 14, 40),
            "<ramon@delmonte-supplies.invalid>",
            "smtp.delmonte-supplies.invalid",
            all_pass("delmonte-supplies.invalid"),
            """
            Hi,

            Attached is the updated price list you asked for. If the sheet looks empty,
            click Enable Content at the top so the prices load.

            Thanks,
            Ramon
            """,
            parts=[
                Part(
                    "Price_List_Nov2026.xlsm",
                    XLSM,
                    office(
                        "xl/workbook.xml",
                        "Harmless test text",
                        {"xl/vbaProject.bin": "Harmless test text, not a macro"},
                    ),
                )
            ],
        ),
        Mail(
            "phishing",
            "business email compromise",
            "Supplier asks to change the bank account",
            "Plain words, no link, no file, all checks pass. Hard to catch with fixed rules.",
            '"Teresa Kunwari" <billing@isla-packaging.invalid>',
            "Change of remittance details",
            (11, 12, 9, 5),
            "<billing@isla-packaging.invalid>",
            "mail.isla-packaging.invalid",
            all_pass("isla-packaging.invalid"),
            """
            Hello,

            Our company is moving to a new bank this month. For the pending October
            balance, please remit to the new account below instead of the old one.

            Account name: Isla Packaging (sample)
            Account number: 0000-0000-00

            Please send me the deposit slip once done so I can update our records.

            Best regards,
            Teresa
            """,
        ),
        Mail(
            "phishing",
            "business email compromise",
            "Boss asks for gift cards",
            "Sent from a free mailbox with a manager's name. No link or file.",
            '"Engr. Roberto Halimbawa" <office.desk.sample.not.real@gmail.com>',
            "Quick favor",
            (11, 13, 8, 47),
            "<office.desk.sample.not.real@gmail.com>",
            "mail-sor-f41.google.com",
            all_pass("gmail.com"),
            """
            Are you at your desk? I am in a meeting and cannot take calls.

            I need you to buy five gift cards worth PHP 2,000 each for our clients.
            Scratch the back and send me photos of the codes here. I will reimburse you
            this afternoon. Keep this between us for now, it is a surprise.

            Sent from my iPhone
            """,
            ip="192.0.2.41",
        ),
        Mail(
            "phishing",
            "disguised attachment",
            "Payment receipt that is really a program",
            "The name says PDF but the first bytes are those of a Windows program.",
            '"Payments Desk" <payments@clearledger.invalid>',
            "Proof of payment",
            (11, 10, 16, 21),
            "<payments@clearledger.invalid>",
            "out.clearledger.invalid",
            all_pass("clearledger.invalid"),
            """
            Hi,

            Payment has been sent. The receipt is attached for your records.

            Thank you.
            """,
            parts=[Part("receipt.pdf", "application/pdf", fake_program())],
        ),
        Mail(
            "phishing",
            "html smuggling",
            "Account statement page that builds a file",
            "The attached page assembles a download by itself. The data is harmless words.",
            '"Statement Delivery" <estatement@docs-delivery.invalid>',
            "Your October statement is ready",
            (11, 6, 7, 30),
            "<estatement@docs-delivery.invalid>",
            "mail.docs-delivery.invalid",
            auth("pass", "docs-delivery.invalid", "none", "", "none", "docs-delivery.invalid"),
            """
            Good day,

            Your statement for October is attached. Open the file in your browser to view it.

            This is an automated message.
            """,
            parts=[Part("Statement_October.html", "text/html", SMUGGLING_PAGE.encode("ascii"))],
        ),
        Mail(
            "phishing",
            "quishing",
            "GCash QR code for account upgrade",
            "The link exists only inside the QR picture.",
            '"GCash Advisory" <advisory@gc-notice.invalid>',
            "Scan to keep your wallet limit",
            (11, 16, 11, 3),
            "<advisory@gc-notice.invalid>",
            "mail.gc-notice.invalid",
            auth(
                "pass",
                "gc-notice.invalid",
                "pass",
                "gc-notice.invalid",
                "none",
                "gc-notice.invalid",
            ),
            """
            Hello,

            New wallet limits start on December 1. Scan the QR code with your phone
            camera to update your profile and keep your current limit.
            """,
            page("""
            <p>Hello,</p>
            <p>New wallet limits start on December 1. Scan the QR code with your phone camera
            to update your profile and keep your current limit.</p>
            <p><img src="cid:code" alt="QR code" width="240"></p>
            """),
            parts=[
                Part("code.png", "image/png", qr_png("http://gcash-verify.invalid/login"), "code")
            ],
        ),
        Mail(
            "phishing",
            "form host lure",
            "Mailbox full, update on an online form",
            "Uses a real form service with an address that cannot exist.",
            '"IT Helpdesk" <helpdesk@campus-support.invalid>',
            "Mailbox storage is 98% full",
            (11, 17, 13, 15),
            "<helpdesk@campus-support.invalid>",
            "relay.campus-support.invalid",
            all_pass("campus-support.invalid"),
            """
            Dear user,

            Your mailbox has reached its storage limit. You will not be able to receive new
            messages. Fill in the form with your email and password to add more space:

            https://docs.google.com/forms/d/e/SAMPLE-NOT-A-REAL-FORM/viewform

            IT Helpdesk
            """,
        ),
        Mail(
            "phishing",
            "form host lure",
            "BPI sign-in page on a free web host",
            "Free website hosting used for a bank lure. The address cannot be registered.",
            '"BPI Online" <notice@bp-alerts.invalid>',
            "New device signed in to your account",
            (11, 18, 20, 44),
            "<bounce@bp-alerts.invalid>",
            "mta3.bp-alerts.invalid",
            auth("pass", "bp-alerts.invalid", "none", "", "none", "bp-alerts.invalid"),
            html=page("""
            <p>A new device signed in to your BPI Online account on November 18 at 8:39 PM.</p>
            <p>If this was not you, sign in below to remove the device.</p>
            <p><a href="https://sample_not_real.pages.dev/">Review sign-in</a></p>
            <p>Bank of the Philippine Islands</p>
            """),
        ),
        Mail(
            "phishing",
            "philippine brand",
            "Taglish GCash account lock",
            "Mixed Tagalog and English, as many real scam messages are.",
            '"GCash Help" <help@gcash-center.invalid>',
            "Na-lock ang iyong GCash account",
            (11, 19, 18, 26),
            "<help@gcash-center.invalid>",
            "vps12.gcash-center.invalid",
            auth("softfail", "gcash-center.invalid", "none", "", "fail", "gcash-center.invalid"),
            """
            Mahal naming customer,

            Na-lock po ang iyong GCash account dahil sa kahina-hinalang aktibidad. I-verify
            agad ang iyong account sa loob ng 24 oras para hindi ito tuluyang ma-suspend.

            I-click ang link: http://gcash-center.invalid/verify

            Ihanda ang iyong MPIN at ang OTP na matatanggap mo sa text.

            Salamat po,
            GCash Help
            """,
            reverse_dns="",
            ip="203.0.113.52",
        ),
        Mail(
            "phishing",
            "philippine brand",
            "Taglish Shopee raffle prize",
            "A prize lure that asks for a small fee first.",
            '"Shopee Rewards PH" <rewards@shopee-raffle.invalid>',
            "Congrats! Ikaw ang napili sa 12.12 raffle",
            (12, 1, 12, 12),
            "<rewards@shopee-raffle.invalid>",
            "send.shopee-raffle.invalid",
            all_pass("shopee-raffle.invalid"),
            """
            Congrats ka-Shopee!

            Nanalo ka ng PHP 20,000 at bagong cellphone sa aming 12.12 raffle. Para makuha
            ang premyo, magbayad lang ng PHP 150 na processing fee dito:

            https://shopee-raffle.invalid/claim

            Hanggang ngayong gabi na lang ito!
            """,
        ),
        Mail(
            "phishing",
            "philippine brand",
            "LBC parcel on hold",
            "Small redelivery fee lure.",
            '"LBC Express" <tracking@parcel-hold.invalid>',
            "Parcel on hold: address incomplete",
            (11, 20, 9, 33),
            "<tracking@parcel-hold.invalid>",
            "mail.parcel-hold.invalid",
            auth("pass", "parcel-hold.invalid", "none", "", "none", "parcel-hold.invalid"),
            html=page("""
            <p>Hi Ma'am/Sir,</p>
            <p>Hindi po namin na-deliver ang inyong parcel dahil kulang ang address.
            Please update your address and pay the PHP 45 redelivery fee.</p>
            <p><a href="https://parcel-hold.invalid/ph/redeliver">Update address</a></p>
            <p>The parcel will be returned to the sender after 2 days.</p>
            """),
        ),
        Mail(
            "phishing",
            "philippine brand",
            "Pag-IBIG MP2 dividend release",
            "Government savings program used as bait.",
            '"Pag-IBIG Fund" <mp2@pagibig-dividend.invalid>',
            "MP2 dividend ready for release",
            (11, 23, 15, 8),
            "<mp2@pagibig-dividend.invalid>",
            "mail.pagibig-dividend.invalid",
            auth(
                "none", "pagibig-dividend.invalid", "none", "", "none", "pagibig-dividend.invalid"
            ),
            """
            Dear Member,

            Your 2026 MP2 dividend of PHP 18,640.00 is ready for release. Log in and enter
            your MID number and bank details so we can credit the amount:

            http://pagibig-dividend.invalid/release

            Unclaimed dividends will be forfeited on November 30.
            """,
        ),
        Mail(
            "phishing",
            "lookalike link",
            "Landbank link with a swapped letter",
            "One letter in the link is Cyrillic and only looks like the Latin one.",
            '"Customer Care" <care@accountcare-ph.invalid>',
            "Update your records",
            (11, 24, 10, 50),
            "<care@accountcare-ph.invalid>",
            "mail.accountcare-ph.invalid",
            all_pass("accountcare-ph.invalid"),
            html=page("""
            <p>Good day,</p>
            <p>We are updating the records of all Landbank depositors. Please check that your
            contact details are correct.</p>
            <p><a href="https://www.landb\u0430nk.invalid/records">www.landbank.com</a></p>
            <p>Thank you for banking with us.</p>
            """),
        ),
        Mail(
            "phishing",
            "free mailbox brand",
            "BDO customer care on a Gmail address",
            "Passes all checks for Gmail. The name claims to be a bank. No link.",
            '"BDO Unibank Customer Care" <bdo.care.sample.not.real@gmail.com>',
            "Case number 88120 about your card",
            (11, 25, 17, 2),
            "<bdo.care.sample.not.real@gmail.com>",
            "mail-sor-f65.google.com",
            all_pass("gmail.com"),
            """
            Good afternoon,

            We noticed a charge of PHP 9,850.00 on your card that looks unusual. To reverse
            it, reply to this email with your full name, birthday, card number and the
            three digits at the back.

            Case number: 88120
            BDO Customer Care
            """,
            ip="192.0.2.65",
        ),
        Mail(
            "phishing",
            "disguised attachment",
            "Purchase order in a disk image",
            "Disk images are used to slip files past mail filters.",
            '"Purchasing" <purchasing@harborline.invalid>',
            "PO 7741 for your confirmation",
            (11, 26, 8, 19),
            "<purchasing@harborline.invalid>",
            "mail.harborline.invalid",
            all_pass("harborline.invalid"),
            """
            Dear supplier,

            Find attached PO 7741. Please confirm price and delivery date today.

            Purchasing Department
            """,
            parts=[
                Part(
                    "PO_7741.iso",
                    "application/octet-stream",
                    b"\x00" * 32769 + b"CD001\x01\x00" + b"Harmless test text, not a disk image.",
                )
            ],
        ),
        Mail(
            "phishing",
            "disguised attachment",
            "Scanned document that is a shortcut",
            "A Windows shortcut can start other programs. This one is only a header and words.",
            '"Office Scanner" <scanner@docscan.invalid>',
            "Scanned document from 3rd floor",
            (11, 27, 11, 55),
            "<scanner@docscan.invalid>",
            "mail.docscan.invalid",
            auth("pass", "docscan.invalid", "none", "", "none", "docscan.invalid"),
            """
            A document was scanned and sent to you.

            Pages: 2
            File: Scan_0093.pdf
            """,
            parts=[
                Part(
                    "Scan_0093.pdf.lnk",
                    "application/octet-stream",
                    b"L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F"
                    + b"\x00" * 56
                    + b"Harmless test text, not a shortcut.",
                )
            ],
        ),
        Mail(
            "phishing",
            "philippine brand",
            "Globe points about to expire",
            "Telco rewards lure, usually sent as a text message as well.",
            '"Globe Rewards" <rewards@globe-points.invalid>',
            "Your 8,450 points expire tonight",
            (11, 27, 19, 30),
            "<bounce@sendout77.invalid>",
            "mta.sendout77.invalid",
            auth("pass", "sendout77.invalid", "none", "", "fail", "globe-points.invalid"),
            """
            Dear subscriber,

            Your 8,450 Globe Rewards points will expire tonight. Redeem them now for a
            phone, earbuds or a power bank:

            https://globe-points.invalid/redeem

            A delivery fee of PHP 29 applies. Have your card ready.
            """,
        ),
        Mail(
            "phishing",
            "ordinary lure",
            "Missed voicemail",
            "Little text, one link, all checks pass.",
            '"Voicemail" <no-reply@vm-relay.invalid>',
            "You have 1 new voice message (0:42)",
            (11, 30, 10, 4),
            "<no-reply@vm-relay.invalid>",
            "mail.vm-relay.invalid",
            all_pass("vm-relay.invalid"),
            html=page("""
            <p>You received a voice message.</p>
            <p>Length: 42 seconds<br>Received: November 30, 10:02 AM</p>
            <p><a href="https://vm-relay.invalid/play?m=10042">Play message</a></p>
            """),
        ),
        Mail(
            "phishing",
            "ordinary lure",
            "Shared document",
            "Looks like a normal sharing notice. Hard to tell apart by rules.",
            '"Carlo Kunwari via SharePoint" <share@docs-online.invalid>',
            'Carlo shared "Salary adjustment 2027" with you',
            (12, 2, 9, 41),
            "<share@docs-online.invalid>",
            "mail.docs-online.invalid",
            all_pass("docs-online.invalid"),
            html=page("""
            <p>Carlo Kunwari shared a file with you.</p>
            <p><b>Salary adjustment 2027.xlsx</b></p>
            <p><a href="https://docs-online.invalid/s/8f2kq">Open</a></p>
            <p>This link works only for you.</p>
            """),
        ),
        Mail(
            "phishing",
            "philippine brand",
            "SSS salary loan approval",
            "The link is a bare number address.",
            '"SSS Member Services" <loans@member-desk.invalid>',
            "Approved na ang iyong salary loan",
            (12, 3, 13, 27),
            "<loans@member-desk.invalid>",
            "mail.member-desk.invalid",
            auth("pass", "member-desk.invalid", "none", "", "none", "member-desk.invalid"),
            """
            Magandang araw po,

            Approved na po ang inyong SSS salary loan na PHP 32,000. Paki-confirm ang
            inyong account number at password sa link para ma-release ang pera:

            http://203.0.113.80/sss/loan

            Maraming salamat po.
            """,
        ),
        Mail(
            "phishing",
            "ordinary lure",
            "Work from home offer",
            "Recruitment scam with no link or file, only a chat contact.",
            '"HR Joy" <joy@dailytask-jobs.invalid>',
            "Part-time online job, PHP 3,500 per day",
            (12, 4, 21, 10),
            "<joy@dailytask-jobs.invalid>",
            "mail.dailytask-jobs.invalid",
            all_pass("dailytask-jobs.invalid"),
            """
            Hi po! Nakita namin ang resume mo online.

            Naghahanap kami ng part-time na mag-like ng mga video. Kikita ka ng PHP 3,500
            kada araw, kahit nasa bahay lang. Walang experience na kailangan.

            Message mo lang si Ma'am Joy sa Telegram: @sample_not_real_joy
            """,
        ),
        Mail(
            "phishing",
            "credential form",
            "Streaming payment failed, with a form inside",
            "The email itself contains a form that asks for a password and card number.",
            '"Netflix" <billing@nf-account.invalid>',
            "Payment declined",
            (12, 7, 6, 58),
            "<billing@nf-account.invalid>",
            "mail.nf-account.invalid",
            auth(
                "pass",
                "nf-account.invalid",
                "pass",
                "nf-account.invalid",
                "none",
                "nf-account.invalid",
            ),
            html=page("""
            <p>We could not process your last payment. Update your details to keep watching.</p>
            <form action="https://nf-account.invalid/update" method="post">
            <p>Email <input type="email" name="email"></p>
            <p>Password <input type="password" name="password"></p>
            <p>Card number <input type="text" name="card_number"></p>
            <p><button type="submit">Update</button></p>
            </form>
            """),
        ),
    ]


def benign_mails() -> List[Mail]:
    return [
        Mail(
            "benign",
            "marketing",
            "Coffee shop sale through a mailing service",
            "Bounces go to the mailing service and every link is a tracking link.",
            '"Kape Norte" <hello@kapenorte.example.com>',
            "Last chance: 50% off ends tonight!",
            (11, 9, 17, 0),
            "<bounce-mc.us21_10042.77120-reader=example.net@mail77.sendservice.example.org>",
            "mail77.sendservice.example.org",
            auth(
                "pass",
                "mail77.sendservice.example.org",
                "pass",
                "kapenorte.example.com",
                "pass",
                "kapenorte.example.com",
            ),
            """
            LAST CHANCE! 50% off all beans ends tonight at 11:59 PM.

            Hurry, stocks are limited. Shop now:
            https://kapenorte.sendservice.example.org/track/click?u=1f0a&id=77120&e=c31

            You are receiving this because you signed up at our Baguio store.
            Unsubscribe: https://kapenorte.sendservice.example.org/unsubscribe?u=1f0a
            """,
            page("""
            <h1>LAST CHANCE! 50% off all beans ends tonight</h1>
            <p>Hurry, stocks are limited.</p>
            <p><a href="https://kapenorte.sendservice.example.org/track/click?u=1f0a&amp;id=77120">
            Shop now</a></p>
            <p>You are receiving this because you signed up at our Baguio store.
            <a href="https://kapenorte.sendservice.example.org/unsubscribe?u=1f0a">Unsubscribe</a></p>
            """),
            ip="198.51.100.77",
            reply_to="<hello@kapenorte.example.com>",
            extra=[
                (
                    "List-Unsubscribe",
                    "<https://kapenorte.sendservice.example.org/unsubscribe?u=1f0a>",
                ),
                ("Precedence", "bulk"),
            ],
        ),
        Mail(
            "benign",
            "marketing",
            "Voucher from a small shop without its own signature",
            "Signed only by the mailing service, so DKIM does not match the sender.",
            '"Tindahan ni Aling Nena" <orders@alingnena.example.com>',
            "Free PHP 100 voucher inside, claim it today",
            (11, 10, 9, 0),
            "<bounces+448812-reader=example.net@em4412.mailer.example.org>",
            "o1.em4412.mailer.example.org",
            auth(
                "pass",
                "em4412.mailer.example.org",
                "pass",
                "mailer.example.org",
                "none",
                "alingnena.example.com",
            ),
            html=page("""
            <p>Hi Sample,</p>
            <p>Thank you for your first order! Here is a free PHP 100 voucher for your next one:
            <b>SALAMAT100</b></p>
            <p><a href="https://em4412.mailer.example.org/ls/click?upn=u001.8Jq2">
            Claim voucher</a></p>
            <p>Valid until November 30. Minimum spend of PHP 500.</p>
            <p><a href="https://em4412.mailer.example.org/wf/unsubscribe?upn=u001">Unsubscribe</a></p>
            """),
            ip="198.51.100.44",
        ),
        Mail(
            "benign",
            "security advisory",
            "GCash reminder about scams",
            "A genuine style of warning that names the same secrets a scammer asks for.",
            '"GCash" <noreply@gcash.com>',
            "Never share your MPIN or OTP",
            (11, 11, 10, 0),
            "<noreply@gcash.com>",
            "mail.gcash.com",
            all_pass("gcash.com"),
            """
            Hi Ka-GCash,

            Scammers are sending fake messages that say your account will be suspended.

            We will never ask for your MPIN or OTP by call, text or email. Do not share them
            with anyone, even if the person says they are from GCash.

            If you get a message like this, report it in the GCash app Help Center.

            Stay safe,
            GCash
            """,
        ),
        Mail(
            "benign",
            "security advisory",
            "BDO reminder about fake emails",
            "Describes phishing in detail, including threats and links.",
            '"BDO Unibank" <advisory@bdo.com.ph>',
            "Beware of phishing emails",
            (11, 12, 15, 30),
            "<advisory@bdo.com.ph>",
            "mail.bdo.com.ph",
            all_pass("bdo.com.ph"),
            html=page("""
            <p>Dear Client,</p>
            <p>Be careful with emails that tell you to act immediately or lose access to your
            account. These are signs of phishing.</p>
            <ul>
            <li>BDO does not ask for your password, card number, CVV or One-Time PIN.</li>
            <li>Do not click links in emails that ask you to log in.</li>
            <li>Type the address of our website yourself.</li>
            </ul>
            <p>Learn more at <a href="https://www.bdo.com.ph/">www.bdo.com.ph</a>.</p>
            """),
        ),
        Mail(
            "benign",
            "forwarded",
            "Alumni address that forwards to a personal inbox",
            "SPF and DKIM break on the way. The receiving server trusts the ARC chain.",
            '"Dr. Elena Halimbawa" <elena@science.example.com>',
            "Notes from Saturday's talk",
            (11, 14, 19, 22),
            "<elena@science.example.com>",
            "forward.alumni.example.org",
            auth(
                "fail",
                "science.example.com",
                "fail",
                "science.example.com",
                "fail",
                "science.example.com",
            )
            + "; arc=pass (i=1 spf=pass dkim=pass dmarc=pass)",
            """
            Hi all,

            Thank you for coming on Saturday. My slides are here:
            https://science.example.com/talks/reef-survey

            Elena

            --
            Forwarded by the alumni mail service
            """,
            to="Sample Reader <reader@alumni.example.org>",
            ip="198.51.100.12",
            extra=[
                (
                    "ARC-Seal",
                    "i=1; a=rsa-sha256; t=1794655320; cv=none; d=alumni.example.org; s=arc; "
                    "b=U0FNUExF",
                ),
                (
                    "ARC-Message-Signature",
                    "i=1; a=rsa-sha256; c=relaxed/relaxed; d=alumni.example.org; s=arc; "
                    "h=from:to:subject:date; bh=U0FNUExF; b=U0FNUExF",
                ),
                (
                    "ARC-Authentication-Results",
                    "i=1; mx.alumni.example.org; spf=pass smtp.mailfrom=science.example.com; "
                    "dkim=pass header.d=science.example.com; "
                    "dmarc=pass header.from=science.example.com",
                ),
            ],
            earlier_hops=[
                "from mail.science.example.com (mail.science.example.com [192.0.2.90]) by "
                "mx.alumni.example.org with ESMTPS id FWD1; Sat, 14 Nov 2026 19:22:01 +0800"
            ],
        ),
        Mail(
            "benign",
            "mailing list",
            "Question on a programming mailing list",
            "The list adds a footer, which breaks the original signature.",
            '"Paolo Halimbawa" <paolo@dev.example.com>',
            "[py-users] Reading large CSV files",
            (11, 15, 22, 17),
            "<py-users-bounces@lists.example.org>",
            "lists.example.org",
            auth("pass", "lists.example.org", "fail", "dev.example.com", "fail", "dev.example.com"),
            """
            Hi everyone,

            What do you use to read a 4 GB CSV file without running out of memory? I tried
            reading it in chunks but it is slow.

            Paolo
            _______________________________________________
            py-users mailing list
            https://lists.example.org/mailman/listinfo/py-users
            """,
            to="py-users@lists.example.org",
            reply_to="<py-users@lists.example.org>",
            ip="198.51.100.30",
            extra=[
                ("List-Id", "Python users <py-users.lists.example.org>"),
                ("List-Post", "<mailto:py-users@lists.example.org>"),
                ("Precedence", "list"),
            ],
        ),
        Mail(
            "benign",
            "filipino",
            "Timesheet reminder from the office",
            "Everyday office Tagalog with a deadline.",
            '"Grace Halimbawa" <grace@office.example.com>',
            "Paalala: DTR ngayong araw",
            (11, 16, 8, 30),
            "<grace@office.example.com>",
            "mail.office.example.com",
            all_pass("office.example.com"),
            """
            Magandang umaga po sa lahat,

            Paki-submit po ng inyong DTR bago mag-5 PM ngayong araw para maisama sa payroll.
            Kung may tanong, puntahan lang ako sa 3rd floor o tumawag sa local 214.

            Maraming salamat po,
            Grace
            """,
        ),
        Mail(
            "benign",
            "filipino",
            "Family plans and sharing costs",
            "Relatives do talk about GCash and sending money.",
            '"Ate Joy" <joy.family.sample.not.real@gmail.com>',
            "Noche Buena ambagan",
            (12, 5, 20, 15),
            "<joy.family.sample.not.real@gmail.com>",
            "mail-sor-f44.google.com",
            all_pass("gmail.com"),
            """
            Hi bunso!

            Kumusta ka na? Magpaplano na tayo ng Noche Buena. Ako na sa ham at keso de bola,
            ikaw na sa fruit salad ha.

            Yung ambag natin kay Mama, PHP 500 each. I-GCash mo na lang sa akin pag may time
            ka, hindi naman urgent. Dala ka rin ng extra na upuan kung meron.

            Ingat!
            Ate
            """,
            ip="192.0.2.44",
        ),
        Mail(
            "benign",
            "business",
            "Monthly invoice as a PDF",
            "A normal bill from a supplier, with payment details.",
            '"Luzon Print Works" <billing@printworks.example.com>',
            "Invoice 3302 for November",
            (11, 30, 9, 12),
            "<billing@printworks.example.com>",
            "mail.printworks.example.com",
            all_pass("printworks.example.com"),
            """
            Hi Sample,

            Attached is invoice 3302 for the November flyers, PHP 6,400.00, due on
            December 15. You can pay by bank transfer to the same account as last month.

            Thank you for your business.

            Carmen Halimbawa
            Luzon Print Works
            """,
            parts=[Part("Invoice_3302.pdf", "application/pdf", pdf("Invoice 3302 sample"))],
        ),
        Mail(
            "benign",
            "receipt",
            "Ride receipt from Grab",
            "An everyday receipt that names a brand on its own domain.",
            '"Grab" <no-reply@grab.com>',
            "Your Grab E-Receipt",
            (11, 18, 18, 52),
            "<no-reply@grab.com>",
            "mail.grab.com",
            all_pass("grab.com"),
            html=page("""
            <p>Hope you had an enjoyable ride!</p>
            <p>Total: PHP 214.00<br>Paid with: Cash<br>Date: 18 Nov 2026</p>
            <p>Something wrong with your fare? Open the trip in the Grab app and choose Help.</p>
            """),
        ),
        Mail(
            "benign",
            "account notice",
            "Password reset the user asked for",
            "Has a link, a time limit and the word password, all for a good reason.",
            '"Example Library" <accounts@library.example.org>',
            "Reset your password",
            (11, 19, 7, 45),
            "<accounts@library.example.org>",
            "mail.library.example.org",
            all_pass("library.example.org"),
            """
            Hi Sample,

            You asked to reset your library password. Use this link within 30 minutes:

            https://library.example.org/reset/7f3a91

            If you did not ask for this, ignore this email. Your password will stay the same.

            Example Library
            """,
        ),
        Mail(
            "benign",
            "newsletter",
            "Home and travel newsletter",
            "Uses smart, globe, grab and maya as ordinary words.",
            '"Smart Living Weekly" <editor@smartliving.example.org>',
            "Smart storage ideas and a trip around the globe",
            (11, 21, 8, 0),
            "<editor@smartliving.example.org>",
            "mail.smartliving.example.org",
            all_pass("smartliving.example.org"),
            html=page("""
            <p>Hello Sample,</p>
            <p>Grab a coffee and enjoy this week's stories:</p>
            <ul>
            <li><a href="https://smartliving.example.org/storage">Smart storage for small
            condos</a></li>
            <li><a href="https://smartliving.example.org/globe">Seven markets around the
            globe</a></li>
            <li><a href="https://smartliving.example.org/birds">Spotting the maya bird in
            Manila</a></li>
            </ul>
            <p><a href="https://smartliving.example.org/unsubscribe">Unsubscribe</a></p>
            """),
            extra=[("List-Unsubscribe", "<https://smartliving.example.org/unsubscribe>")],
        ),
        Mail(
            "benign",
            "personal",
            "A friend named Maya",
            "The sender's first name is also a wallet brand.",
            '"Maya Halimbawa" <maya.friend.sample.not.real@gmail.com>',
            "Reunion photos",
            (11, 22, 21, 36),
            "<maya.friend.sample.not.real@gmail.com>",
            "mail-sor-f50.google.com",
            all_pass("gmail.com"),
            """
            Hi!

            So good to see everyone last night. I will upload the reunion photos this weekend
            and send you the album. Do you still have the group shot from 2019?

            Hugs,
            Maya
            """,
            ip="192.0.2.50",
        ),
        Mail(
            "benign",
            "event",
            "Concert poster with a QR code",
            "The QR code opens the organizer's own site.",
            '"Town Choir" <events@townchoir.example.org>',
            "Christmas concert on December 12",
            (11, 24, 12, 0),
            "<events@townchoir.example.org>",
            "mail.townchoir.example.org",
            all_pass("townchoir.example.org"),
            """
            You are invited to our Christmas concert on December 12, 6 PM, at the town plaza.

            Entrance is free. Scan the code on the poster for the program.
            """,
            page("""
            <p>You are invited to our Christmas concert on December 12, 6 PM, at the town
            plaza.</p>
            <p>Entrance is free. Scan the code on the poster for the program.</p>
            <p><img src="cid:poster" alt="Concert poster" width="240"></p>
            """),
            parts=[
                Part(
                    "poster.png",
                    "image/png",
                    qr_png("https://townchoir.example.org/concert"),
                    "poster",
                )
            ],
        ),
        Mail(
            "benign",
            "form host",
            "Class survey on an online form",
            "Teachers use the same form service that scammers abuse.",
            '"Prof. Ana Halimbawa" <ana@school.example.org>',
            "Short survey for our class",
            (11, 25, 9, 20),
            "<ana@school.example.org>",
            "mail.school.example.org",
            all_pass("school.example.org"),
            """
            Dear class,

            Please answer this five-question survey about our field trip by Friday:

            https://docs.google.com/forms/d/e/SAMPLE-NOT-A-REAL-FORM/viewform

            It takes about three minutes. No names needed.

            Prof. Ana
            """,
        ),
        Mail(
            "benign",
            "business",
            "Meeting minutes in Word",
            "An ordinary .docx between coworkers.",
            '"Nico Halimbawa" <nico@office.example.com>',
            "Minutes of the November 25 meeting",
            (11, 26, 16, 5),
            "<nico@office.example.com>",
            "mail.office.example.com",
            all_pass("office.example.com"),
            """
            Hi team,

            Attached are the minutes from yesterday. Let me know if I missed anything.

            Nico
            """,
            parts=[Part("Minutes_Nov25.docx", DOCX, office("word/document.xml", "Sample minutes"))],
        ),
        Mail(
            "benign",
            "calendar",
            "Meeting invitation",
            "A calendar file sent by a coworker.",
            '"Liza Halimbawa" <liza@office.example.com>',
            "Invitation: Year-end planning, Thu Nov 26, 2 PM",
            (11, 23, 9, 0),
            "<liza@office.example.com>",
            "mail.office.example.com",
            all_pass("office.example.com"),
            """
            You have been invited to Year-end planning.

            When: Thursday, November 26, 2 PM to 3 PM
            Where: Meeting Room 2
            """,
            parts=[Part("invite.ics", "text/calendar", INVITE.encode("ascii"))],
        ),
        Mail(
            "benign",
            "account notice",
            "One-time code the user asked for",
            "Shops really do send codes like this.",
            '"Example Books" <no-reply@books.example.com>',
            "Your login code is 000000",
            (11, 28, 13, 14),
            "<no-reply@books.example.com>",
            "mail.books.example.com",
            all_pass("books.example.com"),
            """
            Your one-time password (OTP) is 000000. Enter it on the sign-in page within
            10 minutes.

            Do not share this code with anyone. Our staff will never ask for it.

            Example Books
            """,
        ),
        Mail(
            "benign",
            "account notice",
            "Electric bill with a disconnection reminder",
            "A real bill can sound like a threat.",
            '"Sample Electric Cooperative" <ebill@electric.example.org>',
            "Your bill is due on December 3",
            (11, 29, 6, 30),
            "<ebill@electric.example.org>",
            "mail.electric.example.org",
            all_pass("electric.example.org"),
            """
            Dear Customer,

            Your November bill is PHP 1,842.50. Please pay on or before December 3 to avoid
            disconnection.

            View your bill: https://electric.example.org/bills

            You can pay at any of our offices or payment partners. Please disregard this
            notice if you have already paid.
            """,
        ),
        Mail(
            "benign",
            "business",
            "Sales report saved as a web page",
            "A harmless HTML file with a small script, exported from a report tool.",
            '"Dino Halimbawa" <dino@office.example.com>',
            "October sales report",
            (11, 5, 11, 25),
            "<dino@office.example.com>",
            "mail.office.example.com",
            all_pass("office.example.com"),
            """
            Hi,

            Here is the October report. The tool only exports web pages, so open it in your
            browser.

            Dino
            """,
            parts=[Part("sales_october.html", "text/html", SAVED_PAGE.encode("ascii"))],
        ),
        Mail(
            "benign",
            "filipino",
            "Homeowners' meeting and dues",
            "Neutral Filipino with a payment reminder.",
            '"Samahan ng Homeowners" <samahan@barangay.example.org>',
            "Pulong sa Linggo at buwanang bayad",
            (12, 2, 18, 0),
            "<samahan@barangay.example.org>",
            "mail.barangay.example.org",
            all_pass("barangay.example.org"),
            """
            Magandang gabi po mga kapitbahay,

            May pulong po tayo sa Linggo, ika-6 ng Disyembre, 4 PM sa covered court. Pag-uusapan
            natin ang Christmas party at ang bagong iskedyul ng basura.

            Paalala na rin po sa buwanang bayad na PHP 200. Maaaring magbayad kay Aling Rosa sa
            opisina tuwing Sabado. Libre po ang meryenda sa pulong!

            Salamat po.
            """,
        ),
    ]


def numbered() -> List[Tuple[str, Mail]]:
    """Both kinds in date order, so a file name says nothing about its label."""
    mails = sorted(phishing_mails() + benign_mails(), key=lambda mail: mail.when)
    return [(f"mail_{number:02d}.eml", mail) for number, mail in enumerate(mails, start=1)]


def build() -> Dict[str, bytes]:
    """Every corpus file by name, manifest included."""
    files: Dict[str, bytes] = {}
    manifest = []
    for number, (name, mail) in enumerate(numbered(), start=1):
        files[name] = render(mail, number)
        manifest.append(
            {
                "file": name,
                "label": mail.label,
                "category": mail.category,
                "title": mail.title,
                "notes": mail.notes,
            }
        )
    text = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    files["manifest.json"] = text.encode("utf-8")
    return files


def main(argv: Optional[Sequence[str]] = None, write: Callable[[str], object] = print) -> int:
    parser = argparse.ArgumentParser(description="Rebuild the labelled test emails.")
    parser.add_argument("--check", action="store_true", help="only report files that differ")
    options = parser.parse_args(argv)
    if not qr_available():
        write("The QR package is missing, so QR pictures cannot be rebuilt. Install .[qr] first.")
        return 2
    changed = []
    for name, content in build().items():
        path = CORPUS_DIR / name
        if not path.exists() or path.read_bytes() != content:
            changed.append(name)
            if not options.check:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
    write(f"{'Different' if options.check else 'Written'}: {', '.join(changed) or 'nothing'}")
    return 1 if options.check and changed else 0


if __name__ == "__main__":
    sys.exit(main())
