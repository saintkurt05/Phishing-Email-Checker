"""Turns raw .eml (or Outlook .msg) bytes into a ParsedEmail.

Only the standard library is needed. Two extras are optional: extract-msg reads .msg files, and
zxing-cpp with Pillow reads QR codes. Nothing here opens links, loads remote images or runs
attachments.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import hashlib
import io
import logging
import re
import struct
import warnings
from datetime import timezone
from email import message_from_bytes
from email.header import decode_header, make_header
from email.message import Message
from email.parser import BytesHeaderParser, HeaderParser
from email.utils import format_datetime, parseaddr, parsedate_to_datetime
from html.parser import HTMLParser
from importlib import import_module
from importlib.util import find_spec
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit

from .domains import normalize_host
from .models import (
    Address,
    AttachmentInfo,
    AuthResults,
    LinkInfo,
    MissingDependencyError,
    ParsedEmail,
    ReceivedHop,
)
from .textutil import one_line, strip_controls

# Limits keep a hostile file from stalling the checker. Real mail stays far below them.
MAX_BODY_CHARS = 1_000_000
MAX_ADDRESS_CHARS = 1_000
MAX_HEADERS = 500
MAX_TRACE_CHARS = 10_000
MAX_DEPTH = 40  # parts inside parts
MAX_FILENAME_CHARS = 400
MAX_SNIPPET_BYTES = 1_000_000  # per attached web page
MAX_SNIPPETS_TOTAL = 4_000_000
MAX_IMAGES = 40
MAX_IMAGE_BYTES = 10_000_000
MAX_IMAGE_PIXELS = 20_000_000
MAX_PIXELS_TOTAL = 40_000_000
MAX_QR_LINKS = 50
OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
DANGEROUS_SCHEMES = ("javascript", "data", "vbscript", "file")
DISPLAY_HEADERS = (
    "From", "Reply-To", "Return-Path", "To", "Subject", "Date", "Message-ID",
    "Authentication-Results",
)  # fmt: skip


def parse_email(data: bytes) -> ParsedEmail:
    if not data or not data.strip():
        raise ValueError("The file is empty.")
    msg = _read_msg(data) if data.startswith(OLE_MAGIC) else _read_eml(data)

    text_body, html_body, attachments, images = _read_parts(msg)
    html = _read_html(html_body)
    images += [(UNNAMED_IMAGE, image) for image in html.embedded_images()]
    visible = "\n\n".join(part for part in (text_body, html.visible_text) if part.strip())

    return ParsedEmail(
        subject=_header(msg, "Subject"),
        date=_header(msg, "Date"),
        sender=_address(msg, "From"),
        reply_to=_address(msg, "Reply-To"),
        return_path=_address(msg, "Return-Path"),
        to=_header(msg, "To"),
        received=[_received_hop(str(raw)) for raw in msg.get_all("Received", [])],
        auth=_auth_results(msg),
        text_body=text_body,
        html_body=html_body,
        visible_text=visible,
        has_form=html.has_form,
        has_credential_form=html.has_credential_form,
        links=_collect_links(text_body, html) + _qr_links(images),
        attachments=attachments,
        headers=_display_headers(msg),
        raw_headers=[(str(k), _header_text(str(k), v)) for k, v in msg.items()[:MAX_HEADERS]],
    )


class _TooDeepError(Exception):
    pass


class _Part(Message):
    """A message part that knows how deeply it is nested, so that nesting can be limited."""

    depth = 0

    def attach(self, payload: Any) -> None:
        if isinstance(payload, _Part):
            payload.depth = self.depth + 1
            if payload.depth > MAX_DEPTH:
                raise _TooDeepError
        super().attach(payload)


def _read_eml(data: bytes) -> Message:
    data = data.lstrip(b"\r\n \t")
    try:
        return message_from_bytes(data, _class=_Part)
    except (_TooDeepError, RecursionError):
        # No mail program nests parts like this. Read the body as one plain text.
        msg = BytesHeaderParser().parsebytes(data)
        for name in ("Content-Type", "Content-Transfer-Encoding"):
            del msg[name]
        return msg


# --- headers ---------------------------------------------------------------


_TRACE_HEADERS = frozenset(("authentication-results", "dkim-signature", "received"))


def _decode(value: object) -> str:
    raw = str(value)
    try:
        raw = str(make_header(decode_header(raw)))
    except Exception:  # broken encodings are common in spam; keep the raw text
        pass
    return one_line(raw.encode("utf-8", "replace").decode("utf-8"))


def _header_text(name: str, value: object) -> str:
    """One line of text. Headers written by mail servers never use encoded words, so decoding one
    there would only let a sender slip a fake "dmarc=pass" into them."""
    if name.lower() in _TRACE_HEADERS or name.lower().startswith("arc-"):
        return one_line(str(value)[:MAX_TRACE_CHARS])
    return _decode(value)


def _header(msg: Message, name: str) -> str:
    value = msg.get(name)
    return "" if value is None else _header_text(name, value)


def _display_headers(msg: Message) -> Dict[str, str]:
    return {name: _header(msg, name) for name in DISPLAY_HEADERS if msg.get(name) is not None}


def _address(msg: Message, name: str) -> Address:
    value = msg.get(name)
    if value is None:
        return Address()
    raw = " ".join(str(value).split())
    if len(raw) > MAX_ADDRESS_CHARS:  # keep the end, where the real address is
        raw = raw[-MAX_ADDRESS_CHARS:]
    # Read the last <...> ourselves: parseaddr is fooled by names such as
    # "help@bank.com <crook@evil.site>", which is exactly the trick to catch.
    match = re.search(r"<([^<>]*)>[^<>]*$", raw)
    if match:
        display, email = raw[: match.start()], match.group(1)
    else:
        display, email = parseaddr(raw)
    display = _decode(display.strip()).strip().strip("\"'").strip()
    email = one_line(email).strip()
    domain = normalize_host(email.rsplit("@", 1)[1]) if "@" in email else ""
    return Address(display_name=display, email=email, domain=domain)


def _received_hop(raw: str) -> ReceivedHop:
    line = one_line(raw)
    hop = ReceivedHop(raw=line)
    match = re.match(r"from\s+(\S+)(?:\s+\(([^)]*)\))?", line, re.IGNORECASE)
    if match:
        name, details = match.group(1), match.group(2) or ""
        ip = re.search(r"\[(?:IPv6:)?([0-9a-fA-F:.]+)\]", f"{details} {name}")
        hop.ip = ip.group(1) if ip else ""
        helo = re.search(r"\bhelo[= ]([^\s)\]]+)", details, re.IGNORECASE)
        if helo:  # Exim style: from real.name ([ip] helo=claimed.name)
            hop.helo, hop.reverse_dns = normalize_host(helo.group(1)), normalize_host(name)
        else:  # Postfix, Sendmail, Gmail: from claimed.name (real.name [ip])
            hop.helo = normalize_host(name)
            first = details.split()[0] if details.split() else ""
            hop.reverse_dns = "" if first.startswith("[") else normalize_host(first)
    if ";" in line:
        try:
            stamp = parsedate_to_datetime(line.rsplit(";", 1)[1].strip())
            hop.timestamp = stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)
        except (TypeError, ValueError, IndexError, OverflowError):
            pass
    return hop


def _auth_results(msg: Message) -> AuthResults:
    server = ""
    found: Dict[str, str] = {}
    header_present = False
    for name, value in msg.items()[:MAX_HEADERS]:
        name = name.lower()
        if header_present and name == "received":
            break
        if name != "authentication-results":
            continue
        text = _unquoted(str(value))
        first = (text.partition(";")[0].split() or [""])[0]
        verdicts = _verdicts(text)
        if not header_present:
            # Your own mail server adds its header on top. Lower ones may be forged by the sender.
            header_present, server, found = True, first, verdicts
        elif server and "=" not in server and first == server:
            # Some servers split their results over several headers. A forged copy can look just
            # the same, so a lower header may add bad news but never a pass.
            for method, verdict in verdicts.items():
                if verdict != "pass":
                    found.setdefault(method, verdict)
        else:
            break
    return AuthResults(found.get("spf"), found.get("dkim"), found.get("dmarc"), header_present)


def _verdicts(text: str) -> Dict[str, str]:
    found: Dict[str, str] = {}
    pattern = r"(?:^|[; ])(spf|dkim|dmarc)(?:/1)? ?= ?([a-z]+)"
    for method, verdict in re.findall(pattern, text):
        verdict = "pass" if verdict == "bestguesspass" else verdict
        # Mail can carry several DKIM signatures; one valid signature is enough.
        if method not in found or verdict == "pass":
            found[method] = verdict
    return found


def _unquoted(value: str) -> str:
    """Drop (comments) and defuse quoted text, where a sender could plant "; dmarc=pass"."""
    out: List[str] = []
    depth, quoted, escaped = 0, False, False
    for char in one_line(value[:MAX_TRACE_CHARS]):
        if escaped:
            escaped = False
            char = "_"
        elif char == "\\" and (quoted or depth):
            escaped = True
            continue
        elif char == '"' and not depth:
            quoted = not quoted
            continue
        elif char == "(" and not quoted:
            depth += 1
            out.append(" ")
            continue
        elif char == ")" and depth:
            depth -= 1
            continue
        if not depth:
            out.append("_" if quoted and char in " ;=" else char)
    return " ".join("".join(out).lower().split())


# --- body and attachments --------------------------------------------------


UNNAMED_IMAGE = "(unnamed image)"
Image = Tuple[str, bytes]  # name, file content


def _read_parts(msg: Message) -> Tuple[str, str, List[AttachmentInfo], List[Image]]:
    text: List[str] = []
    html: List[str] = []
    attachments: List[AttachmentInfo] = []
    images: List[Image] = []
    snippet_budget = MAX_SNIPPETS_TOTAL
    for part in msg.walk():
        filename = _filename(part)
        is_attachment = part.get_content_disposition() == "attachment" or bool(filename)
        if part.is_multipart():
            if is_attachment and part.get_content_type() == "message/rfc822":
                attachments.append(AttachmentInfo(filename or "(unnamed)", "message/rfc822"))
            continue
        payload = _payload(part)
        kind = part.get_content_type()
        if payload.startswith(_IMAGE_MAGIC):
            images.append((filename or UNNAMED_IMAGE, payload))
        # Mail apps list nameless files too, so a missing name must not hide one.
        if is_attachment or (kind.startswith("application/") and payload):
            item = _attachment(filename, kind, payload, part, snippet_budget)
            snippet_budget -= len(item.text_snippet)
            attachments.append(item)
        elif kind == "text/plain":
            text.append(_to_text(payload, part))
        elif kind == "text/html":
            html.append(_to_text(payload, part))
    return (
        "\n\n".join(text)[:MAX_BODY_CHARS],
        "\n".join(html)[:MAX_BODY_CHARS],
        attachments,
        images,
    )


def _attachment(
    filename: str, kind: str, payload: bytes, part: Message, snippet_budget: int
) -> AttachmentInfo:
    detected, mime = detect_type(payload)
    item = AttachmentInfo(
        filename=filename or "(unnamed)",
        content_type=kind,
        size=len(payload),
        magic_bytes=payload[:64],
        detected_type=detected,
        detected_mime=mime,
    )
    called_web_page = re.search(r"\.(?:s?html?|xhtml?|svg)[. ]*$", filename, re.IGNORECASE)
    declared_web_page = kind in ("text/html", "application/xhtml+xml", "image/svg+xml")
    if detected in ("html", "svg") or (not detected and (called_web_page or declared_web_page)):
        limit = max(0, min(MAX_SNIPPET_BYTES, snippet_budget))
        item.text_snippet = _to_text(payload[:limit], part)
    return item


def _filename(part: Message) -> str:
    try:
        name = part.get_filename()
    except Exception:
        name = None
    name = _decode(name) if name else ""
    if len(name) > MAX_FILENAME_CHARS:  # keep the end, where the real file type is
        name = name[:80] + "\u2026" + name[-(MAX_FILENAME_CHARS - 81) :]
    return name


def _payload(part: Message) -> bytes:
    try:
        payload = part.get_payload(decode=True)
    except Exception:
        payload = None
    return payload if isinstance(payload, bytes) else b""


def _to_text(payload: bytes, part: Message) -> str:
    try:
        declared = part.get_content_charset()
    except Exception:
        declared = None
    wide = payload.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
    for charset in ("utf-16" if wide else None, declared, "utf-8"):
        try:
            if charset:
                return strip_controls(payload.decode(charset)).lstrip("\ufeff")
        except (LookupError, UnicodeError, ValueError):
            continue
    return strip_controls(payload.decode("latin-1"))


# --- what a file really is -------------------------------------------------

_IMAGE_MAGIC = (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"RIFF", b"BM")
_MAGIC: Tuple[Tuple[bytes, str, str], ...] = (
    (b"\x7fELF", "elf", "application/x-executable"),
    (b"\xfe\xed\xfa\xce", "macho", "application/x-mach-binary"),
    (b"\xfe\xed\xfa\xcf", "macho", "application/x-mach-binary"),
    (b"\xce\xfa\xed\xfe", "macho", "application/x-mach-binary"),
    (b"\xcf\xfa\xed\xfe", "macho", "application/x-mach-binary"),
    (b"\x4c\x00\x00\x00\x01\x14\x02\x00", "lnk", "application/x-ms-shortcut"),
    (b"%PDF-", "pdf", "application/pdf"),
    (b"\x89PNG\r\n\x1a\n", "png", "image/png"),
    (b"\xff\xd8\xff", "jpg", "image/jpeg"),
    (b"GIF87a", "gif", "image/gif"),
    (b"GIF89a", "gif", "image/gif"),
    (OLE_MAGIC, "ole", "application/x-ole-storage"),
    (b"Rar!\x1a\x07", "rar", "application/vnd.rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z", "application/x-7z-compressed"),
    (b"\x1f\x8b", "gz", "application/gzip"),
)
_OFFICE = (
    (b"word/", "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
     "application/vnd.ms-word.document.macroEnabled.12"),
    (b"xl/", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
     "application/vnd.ms-excel.sheet.macroEnabled.12"),
    (b"ppt/", "application/vnd.openxmlformats-officedocument.presentationml.presentation",
     "application/vnd.ms-powerpoint.presentation.macroEnabled.12"),
)  # fmt: skip
_MARKUP_LEAD = re.compile(r"(?:\s+|<\?.*?\?>|<!--.*?-->)*", re.DOTALL)
_SVG_HEAD = re.compile(r"<!doctype\s+svg|<svg[\s>]", re.IGNORECASE)
_HTML_HEAD = re.compile(
    r"<!doctype\s+html|<(?:html|head|body|script|meta|title|iframe|form|style|table|div)[\s>]",
    re.IGNORECASE,
)
# Openings that only a script has. A document that mentions these words later does not count.
_SCRIPT_LEAD = re.compile(r"(?:\s+|(?:'|//|rem\s|::)[^\n]*\n)*", re.IGNORECASE)
_SCRIPT_HEAD = re.compile(
    r"#! ?/|@echo\s+(?:off|on)\b|@?(?:powershell|cmd|mshta|wscript|cscript)(?:\.exe)?\s+[-/]|"
    r"on\s+error\s+resume\s+next|set\s+\w+\s*=\s*(?:wscript\.)?createobject\s*\(|"
    r"(?:var\s+\w+\s*=\s*)?new\s+activexobject\s*\(|wscript\.\w|\$erroractionpreference\b|<job[\s>]",
    re.IGNORECASE,
)
_SCRIPT_START = re.compile(
    r"(?:dim|var|function|sub|private|public|const|option\s+explicit)\b", re.IGNORECASE
)
_SCRIPT_CALL = re.compile(r"(?:createobject|activexobject)\s*\(|\bwscript\.\w", re.IGNORECASE)


def detect_type(data: bytes) -> Tuple[str, str]:
    """(type, MIME type) judged by the content alone. ("", "") when it is not recognised."""
    head = data[:4096]
    # Plain text may also begin with the letters MZ; a real program has binary bytes at once.
    if head.startswith(b"MZ") and re.search(rb"[\x00-\x08\x80-\xff]", head[:64]):
        return "exe", "application/vnd.microsoft.portable-executable"
    if head.startswith((b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")) and len(head) >= 8:
        # Mac programs and Java classes share this mark. Next comes a small count of parts on a
        # Mac, and a version number of 45 or more in Java.
        if int.from_bytes(head[4:8], "big") < 45:
            return "macho", "application/x-mach-binary"
        return "exe", "application/java-vm"
    # A disc image starts with free space that can hold another file's opening bytes.
    if data[0x8001:0x8006] in (b"CD001", b"BEA01"):
        return "iso", "application/x-iso9660-image"
    for magic, name, mime in _MAGIC:
        if head.startswith(magic):
            return name, mime
    if head.startswith(b"RIFF") and head[8:12] == b"WEBP":
        return "webp", "image/webp"
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return _zip_type(data)
    return _text_type(head)


def _zip_type(data: bytes) -> Tuple[str, str]:
    """Tell Office files and apps from ordinary zips by the file list. Nothing is unpacked."""
    listing = data
    end = data.rfind(b"PK\x05\x06", max(0, len(data) - 66_000))
    if end >= 0 and len(data) >= end + 16:
        size = struct.unpack("<I", data[end + 12 : end + 16])[0]
        if 0 < size <= end:
            listing = data[end - size : end]
    if re.search(rb"(?:PK\x01\x02.{42}|PK\x03\x04.{26})\[Content_Types\]\.xml", listing, re.DOTALL):
        has_macros = b"vbaproject.bin" in listing.lower()
        for folder, plain, macro in _OFFICE:
            if folder in listing:
                return "ooxml", macro if has_macros else plain
    if b"AndroidManifest.xml" in listing:
        return "zip", "application/vnd.android.package-archive"
    if b"META-INF/MANIFEST.MF" in listing and b".class" in listing:
        return "zip", "application/java-archive"
    return "zip", "application/zip"


def _text_type(head: bytes) -> Tuple[str, str]:
    if head.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        text = head[: len(head) // 2 * 2].decode("utf-16", "replace")
    else:
        text = head.decode("latin-1").replace("\xef\xbb\xbf", "", 1)
    lead = _MARKUP_LEAD.match(text)
    markup = text[lead.end() if lead else 0 :]
    if _SVG_HEAD.match(markup):
        return "svg", "image/svg+xml"
    if _HTML_HEAD.match(markup):
        return "html", "text/html"
    lead = _SCRIPT_LEAD.match(text)
    code = text[lead.end() if lead else 0 :]
    if _SCRIPT_HEAD.match(code) or (_SCRIPT_START.match(code) and _SCRIPT_CALL.search(code)):
        return "script", "text/x-script"
    if b"%PDF-" in head[:1024]:  # PDF readers accept some junk before the mark
        return "pdf", "application/pdf"
    return "", ""


# --- HTML ------------------------------------------------------------------

_BLOCKS = frozenset("p div br tr li table h1 h2 h3 h4 h5 h6 ul ol hr section article form".split())
_HIDDEN = frozenset(("style", "script", "title", "noscript"))


_DATA_IMAGE = re.compile(r"data:image/[\w.+-]{1,20};base64,([A-Za-z0-9+/=\s]{40,})", re.IGNORECASE)
# Boxes that never hold a secret. An "email" box in a newsletter signup is one of them.
_OTHER_INPUTS = frozenset(
    "hidden submit button reset image checkbox radio file search email date range color url".split()
)
_SECRET_FIELD = re.compile(
    r"password|passwd|cardnum|\b(?:pass ?(?:word|code|wd|phrase)|pwd|pswd|m ?pin|pin|otp|"
    r"one time (?:pin|code)|cvv|cvc|cvn|(?:security|verification|authentication) code|"
    r"(?:card|cc) ?(?:no|num|number)|(?:credit|debit|atm) ?card)\b",
    re.IGNORECASE,
)
_NOT_A_LABEL = re.compile(r"\b(?:forgot|never|not|don't|reset|huwag|hindi)\b", re.IGNORECASE)


def _asks_for_secret(words: str) -> bool:
    words = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", words[:300])
    words = " ".join(re.sub(r"[_\-\[\]().:*#\d]", " ", words).split())
    return bool(_SECRET_FIELD.search(words)) and not _NOT_A_LABEL.search(words)


class _HtmlReader(HTMLParser):
    """Collects what a reader would see, plus where each link really goes."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.all_text: List[str] = []
        self.loose_text: List[str] = []  # text outside links, searched for bare URLs
        self.anchors: List[Tuple[str, str]] = []
        self.has_form = False
        self.has_credential_form = False
        self._data_images: List[str] = []
        self._label_from = 0  # where the text beside the next input box starts
        self._hidden = 0
        self._href: Optional[str] = None
        self._label: List[str] = []

    @property
    def visible_text(self) -> str:
        text = re.sub(r"[ \t\xa0]+", " ", "".join(self.all_text))
        return re.sub(r"\s*\n\s*\n\s*", "\n\n", text).strip()

    def embedded_images(self) -> List[bytes]:
        images = []
        for encoded in self._data_images:
            try:
                images.append(base64.b64decode("".join(encoded.split()) + "=="))
            except (binascii.Error, ValueError):
                continue
        return images

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        values = {k: v or "" for k, v in attrs}
        for value in values.values():
            if len(value) > 60 and len(self._data_images) < MAX_IMAGES:
                self._data_images += _DATA_IMAGE.findall(value)
        if tag in _HIDDEN:
            self._hidden += 1
        elif tag == "body":
            self._hidden = 0  # recover from an unclosed <title> or <noscript>
        if tag in _BLOCKS:
            self._add("\n\n")
        if tag in ("a", "area"):
            self._finish_link()
            if values.get("href"):
                self._href = values["href"]
                if tag == "area":
                    self._finish_link()
        elif tag == "img" and self._href is not None and values.get("alt"):
            self._add(values["alt"])
        elif tag == "form":
            self.has_form = True
            if values.get("action"):
                self.anchors.append((values["action"], "(form submits here)"))
        elif tag in ("input", "textarea"):
            self._read_input(values)

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag in _HIDDEN:
            self._hidden = max(0, self._hidden - 1)

    def handle_endtag(self, tag: str) -> None:
        if tag in _HIDDEN:
            self._hidden = max(0, self._hidden - 1)
        elif tag == "a":
            self._finish_link()
        if tag in _BLOCKS:
            self._add("\n\n")

    def _read_input(self, values: Dict[str, str]) -> None:
        kind = values.get("type", "").strip().lower()
        label = "".join(self.all_text[self._label_from :][-20:])[-200:]
        self._label_from = len(self.all_text)
        if kind in _OTHER_INPUTS:
            return
        nearest = [line for line in re.split(r"[.!?]\s|\n\s*\n", label) if line.strip()][-1:]
        hints = [values.get(k, "") for k in ("name", "id", "placeholder", "aria-label", "title")]
        hints.append(values.get("autocomplete", "").replace("one-time-code", "otp"))
        if kind == "password" or any(_asks_for_secret(hint) for hint in hints + nearest):
            self.has_form = self.has_credential_form = True

    def handle_data(self, data: str) -> None:
        if not self._hidden:
            self._add(data)

    def finish(self) -> None:
        self._finish_link()

    def _add(self, text: str) -> None:
        self.all_text.append(text)
        (self.loose_text if self._href is None else self._label).append(text)

    def _finish_link(self) -> None:
        if self._href is not None:
            self.anchors.append((self._href, one_line("".join(self._label))))
        self._href, self._label = None, []


def _without_comments(html: str) -> str:
    """Drop comments, as a browser does. An unclosed one hides everything after it."""
    kept: List[str] = []
    position = 0
    while True:
        start = html.find("<!--", position)
        if start < 0:
            kept.append(html[position:])
            break
        kept.append(html[position:start])
        end = html.find("-->", start + 4)
        if end < 0:
            break
        position = end + 3
    return "".join(kept)


def _close_loose_ends(html: str) -> str:
    """Treat a "<" that never gets its ">" as plain text.

    HTMLParser rescans the rest of the file for each one, which can take minutes.
    """
    end = html.rfind(">") + 1
    return html[:end] + html[end:].replace("<", "&lt;")


def _read_html(html: str) -> _HtmlReader:
    reader = _HtmlReader()
    if html:
        try:
            reader.feed(_close_loose_ends(_without_comments(html)))
            reader.close()
        except Exception:  # badly broken HTML: keep whatever was read so far
            pass
        reader.finish()
    return reader


# --- links -----------------------------------------------------------------

_BARE_URL = re.compile(r"(?<![\w@/.])(?:https?://|www\.)[^\s<>\"'`]{1,2000}", re.IGNORECASE)


def host_of(url: str) -> str:
    try:
        return normalize_host(urlsplit(url).hostname or "")
    except ValueError:
        return ""


def _normalize_url(raw: str) -> str:
    """Clean a URL the way browsers do. Returns "" for links that do not leave the email."""
    url = re.sub(r"[\t\r\n]", "", strip_controls(raw)).strip()
    if url.lower().startswith("www."):
        return "http://" + url
    if url.startswith("//"):
        return "https:" + url
    web = re.match(r"(?i)^(https?):[/\\]*(.*)$", url)
    if web:
        head, sep, tail = web.group(2).partition("?")
        return f"{web.group(1).lower()}://{head.replace(chr(92), '/')}{sep}{tail}"
    scheme = url.partition(":")[0].lower()
    return url if ":" in url and scheme in DANGEROUS_SCHEMES else ""


def _bare_urls(text: str) -> List[str]:
    urls = []
    for match in _BARE_URL.finditer(text):
        url = match.group().rstrip(".,;:!?*_|")
        while (
            url and url[-1] in ")]}" and url.count(url[-1]) > url.count("([{"[")]}".index(url[-1])])
        ):
            url = url[:-1].rstrip(".,;:!?")
        urls.append(url)
    return urls


def _collect_links(text_body: str, html: _HtmlReader) -> List[LinkInfo]:
    candidates = [(url, text, "html") for url, text in html.anchors]
    candidates += [(url, "", "html") for url in _bare_urls("".join(html.loose_text))]
    candidates += [(url, "", "text") for url in _bare_urls(text_body)]
    links: List[LinkInfo] = []
    seen_urls = set()
    seen_pairs = set()
    for raw, text, source in candidates:
        url = _normalize_url(raw)
        # The plain-text copy usually repeats the HTML links; list each place once.
        if not url or (url, text) in seen_pairs or (not text and url in seen_urls):
            continue
        seen_urls.add(url)
        seen_pairs.add((url, text))
        links.append(LinkInfo(url=url, text=text, domain=host_of(url), source=source))
    return links


# --- QR codes --------------------------------------------------------------

_BARE_ADDRESS = re.compile(r"(?i)^(?:[a-z0-9-]{1,63}\.){1,8}[a-z]{2,24}/\S*$")
# Payment codes, Wi-Fi details, contacts and the like are not links.
_OTHER_QR = re.compile(r"(?i)^(?:0002\d\d|(?:begin|wifi|mecard|tel|smsto?|mailto|geo|otpauth):)")


def qr_support_available() -> bool:
    return find_spec("zxingcpp") is not None and find_spec("PIL") is not None


def _qr_links(images: List[Image]) -> List[LinkInfo]:
    links: List[LinkInfo] = []
    if not images or not qr_support_available():
        return links
    seen_images: Set[bytes] = set()
    seen_urls: Set[str] = set()
    pixels_left = MAX_PIXELS_TOTAL
    for name, data in images:
        digest = hashlib.sha256(data).digest()
        if digest in seen_images or len(data) > MAX_IMAGE_BYTES:
            continue
        seen_images.add(digest)
        if len(seen_images) > MAX_IMAGES or pixels_left <= 0:
            break
        texts, pixels = _read_qr_codes(data, pixels_left)
        pixels_left -= pixels
        for text in texts:
            for raw in _qr_addresses(text):
                url = _normalize_url(raw)
                if url and url not in seen_urls and len(links) < MAX_QR_LINKS:
                    seen_urls.add(url)
                    links.append(LinkInfo(url, domain=host_of(url), source="qr", found_in=name))
    return links


def _read_qr_codes(data: bytes, pixel_limit: int) -> Tuple[List[str], int]:
    """The text of every QR code in one image, and how many pixels were looked at."""
    pixels = 0
    try:
        import zxingcpp
        from PIL import Image as PilImage

        with warnings.catch_warnings():
            warnings.simplefilter("error")  # Pillow only warns about suspiciously large images
            picture: Any = PilImage.open(io.BytesIO(data))
        width, height = picture.size  # known from the header, before anything is unpacked
        if min(width, height) < 21 or width * height > min(MAX_IMAGE_PIXELS, pixel_limit):
            return [], 0
        pixels = width * height
        picture.draft("L", (2000, 2000))
        if picture.mode in ("RGBA", "LA", "PA") or "transparency" in picture.info:
            picture = picture.convert("RGBA")
            page = PilImage.new("RGBA", picture.size, "white")
            page.alpha_composite(picture)
            picture = page
        picture = picture.convert("L")
        picture.thumbnail((2000, 2000))
        qr_only: Any = zxingcpp.BarcodeFormat.QRCode  # its type differs between 2.x and 3.x
        found = zxingcpp.read_barcodes(picture, formats=qr_only)
        if not found:  # faint compression noise can hide a clear code; plain black and white helps
            picture = picture.point([0] * 128 + [255] * 128)
            found = zxingcpp.read_barcodes(picture, formats=qr_only)
        return [str(code.text) for code in found], pixels
    except Exception:  # missing package, damaged or hostile image: simply no QR code
        return [], pixels


def _qr_addresses(text: str) -> List[str]:
    text = re.sub(r"(?i)^url(?:to)?:\s*", "", one_line(text))
    if _OTHER_QR.match(text):
        return []
    if _BARE_ADDRESS.match(text):  # phones open these as well
        return ["https://" + text]
    if _normalize_url(text) and " " not in text:
        return [text]
    return _bare_urls(text)


# --- Outlook .msg ----------------------------------------------------------

_MSG_HELP = 'Outlook .msg files need an extra package. Install it with: pip install -e ".[msg]"'
_MSG_BROKEN = (
    "This Outlook file could not be read. It may be damaged, or it may not be a saved email."
)
_MSG_LIBRARIES = ("extract_msg", "olefile", "RTFDE", "compressed_rtf")
MAX_MSG_ATTACHMENTS = 1_000
MAX_MSG_DEPTH = 5
MAX_RTF_BYTES = 1_000_000


def msg_support_available() -> bool:
    return find_spec("extract_msg") is not None


def _read_msg(data: bytes) -> Message:
    try:
        import extract_msg
        from extract_msg.enums import ErrorBehavior
    except ImportError:
        raise MissingDependencyError(_MSG_HELP) from None
    for library in _MSG_LIBRARIES:
        logging.getLogger(library).setLevel(logging.CRITICAL + 1)
    if len(data) < 1536:  # olefile would take anything shorter for a file name
        raise ValueError(_MSG_BROKEN)
    try:
        # The plain base class skips the library's own slow handling of the body.
        with extract_msg.MSGFile(data, errorBehavior=ErrorBehavior.SUPPRESS_ALL) as msg:
            if not str(msg.classType or "").strip():
                raise ValueError(_MSG_BROKEN)
            return _msg_to_message(msg, 0)
    except Exception:
        raise ValueError(_MSG_BROKEN) from None


def _msg_to_message(msg: Any, depth: int) -> Message:
    """Rebuild the email an Outlook file was saved from, so both formats share one path."""
    raw_headers = re.sub(r"^\s*Microsoft Mail Internet Headers[^\n]*\n", "", _prop(msg, "007D"))
    outer = HeaderParser().parsestr(raw_headers.lstrip())
    for name in ("Content-Type", "Content-Transfer-Encoding", "Content-Disposition"):
        del outer[name]

    sender = _prop(msg, "5D01") or _prop(msg, "0C1F") or _prop(msg, "5D02") or _prop(msg, "0065")
    sender = sender if "@" in sender else ""  # inside a company this can be an Exchange path
    name = (_prop(msg, "0C1A") or _prop(msg, "0042")).replace('"', "'")
    fallbacks = {
        "From": f'"{name}" <{sender}>' if name or sender else "",
        "To": _prop(msg, "0E04"),
        "Subject": _prop(msg, "0037"),
        "Date": _msg_date(msg),
        "Message-ID": _prop(msg, "1035"),
    }
    for header, value in fallbacks.items():
        if outer[header] is None and value:
            outer[header] = one_line(value)

    outer["Content-Type"] = "multipart/mixed"
    outer.set_payload([])
    text, html = _prop(msg, "1000"), _msg_html(msg)
    if text:
        outer.attach(_leaf("text/plain", text.encode("utf-8", "replace"), charset="utf-8"))
    if html:
        outer.attach(_leaf("text/html", html.encode("utf-8", "replace"), charset="utf-8"))
    for item in _attempt(lambda: list(msg.attachments)) or []:
        if len(outer.get_payload()) > MAX_MSG_ATTACHMENTS:
            break
        part = _msg_attachment(item, depth)
        if part is not None:
            outer.attach(part)
    return outer


def _attempt(read: Any) -> Any:
    """One unreadable property must not lose the rest of the email."""
    try:
        return read()
    except Exception:
        return None


def _prop(msg: Any, number: str) -> str:
    value = _attempt(lambda: msg.getStringStream(f"__substg1.0_{number}"))
    return value.replace("\x00", "") if isinstance(value, str) else ""


def _msg_date(msg: Any) -> str:
    for number in ("00390040", "0E060040"):  # sent, then delivered
        stamp = _attempt(lambda number=number: format_datetime(msg.getPropertyVal(number)))
        if stamp:
            return str(stamp)
    return ""


def _msg_html(msg: Any) -> str:
    html = _attempt(lambda: msg.getStream("__substg1.0_10130102"))
    if html:
        codepage = _attempt(lambda: int(msg.getPropertyVal("3FDE0003")))
        for charset in ("utf-8", f"cp{codepage}", "cp1252"):
            try:
                return str(html.decode(charset))
            except (LookupError, UnicodeError):
                continue
        return str(html.decode("latin-1"))
    if _prop(msg, "1013"):
        return _prop(msg, "1013")
    # Outlook often keeps the web version of an email only inside its rich text copy.
    packed = _attempt(lambda: msg.getStream("__substg1.0_10090102"))
    if not packed or len(packed) > MAX_RTF_BYTES:
        return ""

    def unpack() -> bytes:
        return bytes(import_module("compressed_rtf").decompress(packed))

    return _html_from_rtf(_attempt(unpack) or b"")


_RTF_TOKEN = re.compile(
    rb"\\'([0-9a-fA-F]{2})|\\u(-?\d{1,6}) ?\??|\\([a-z]{1,32})(-?\d{1,10})? ?|\\(.)|([{}])|[\r\n]+|"
    rb"([^\\{}\r\n]+)",
    re.DOTALL,
)
_RTF_SKIPPED = frozenset((b"fonttbl", b"colortbl", b"stylesheet", b"info", b"pntext"))
_RTF_BREAKS = {b"par": "\r\n", b"line": "\r\n", b"tab": "\t"}


def _html_from_rtf(rtf: bytes) -> str:
    """Take the original HTML back out of an Outlook rich text body, or return ""."""
    if b"\\fromhtml" not in rtf[:2000]:
        return ""
    match = re.search(rb"\\ansicpg(\d{1,5})", rtf[:2000])
    charset = f"cp{match.group(1).decode()}" if match else "cp1252"
    try:
        codecs.lookup(charset)
    except LookupError:
        charset = "cp1252"
    out: List[str] = []
    encoded = bytearray()  # \'xx bytes are joined first: one letter can take two of them
    groups: List[bool] = []
    skip = False  # inside fonts, colours and other parts that are not the message
    rtf_only = False  # between \htmlrtf and \htmlrtf0
    ignorable = False  # just after \*
    for token in _RTF_TOKEN.finditer(rtf):
        code, number, word, value, symbol, brace, text = token.groups()
        if code is None and encoded:
            out.append(encoded.decode(charset, "replace"))
            encoded.clear()
        if brace == b"{":
            groups.append(skip)
        elif brace == b"}":
            skip = groups.pop() if groups else False
        elif word == b"htmlrtf":
            rtf_only = value != b"0"
        elif symbol == b"*":
            ignorable = True
            continue
        elif word is not None and (word in _RTF_SKIPPED or (ignorable and word != b"htmltag")):
            skip = True
        elif skip or rtf_only:
            pass
        elif code is not None:
            encoded.append(int(code, 16))
        elif number is not None:
            out.append(chr(int(number) % 65536))
        elif word is not None:
            out.append(_RTF_BREAKS.get(word, ""))
        elif symbol is not None:
            out.append({b"~": "\xa0", b"_": "-"}.get(symbol, symbol.decode("latin-1")))
        elif text is not None:
            out.append(text.decode(charset, "replace"))
        ignorable = False
    return "".join(out).encode("utf-16", "surrogatepass").decode("utf-16", "replace")


def _msg_attachment(item: Any, depth: int) -> Optional[Message]:
    names = (getattr(item, key, None) for key in ("longFilename", "shortFilename", "displayName"))
    name = one_line(next((str(n) for n in names if n), ""))
    data = _attempt(lambda: item.data)
    kind = str(_attempt(lambda: item.mimetype) or "").strip().lower()
    if not re.match(r"^[\w.+-]+/[\w.+-]+$", kind):
        kind = "application/octet-stream"
    if hasattr(data, "getStringStream"):  # another Outlook email
        part = Message()
        part["Content-Type"] = "message/rfc822"
        if depth < MAX_MSG_DEPTH:
            part.set_payload([_msg_to_message(data, depth + 1)])
    elif isinstance(data, bytes) and kind == "multipart/signed":
        return _read_eml(data)  # a signed email keeps its real parts in one file
    else:
        kind = "application/octet-stream" if kind.startswith(("multipart/", "message/")) else kind
        part = _leaf(kind, data if isinstance(data, bytes) else b"")
    inline = not name and kind.startswith("image/")
    part.add_header(
        "Content-Disposition",
        "inline" if inline else "attachment",
        **({} if inline else {"filename": ("utf-8", "", name or "(unnamed)")}),
    )
    return part


def _leaf(kind: str, data: bytes, charset: str = "") -> Message:
    part = Message()
    part["Content-Type"] = kind + (f'; charset="{charset}"' if charset else "")
    part["Content-Transfer-Encoding"] = "base64"
    part.set_payload(base64.b64encode(data).decode("ascii"))
    return part
