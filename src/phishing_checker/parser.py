"""Turns raw .eml bytes into a ParsedEmail using only the standard library.

Nothing here opens links, loads images or runs attachments.
"""

from __future__ import annotations

import re
from datetime import timezone
from email import message_from_bytes
from email.header import decode_header, make_header
from email.message import Message
from email.utils import parseaddr, parsedate_to_datetime
from html.parser import HTMLParser
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from .domains import normalize_host
from .models import Address, AttachmentInfo, AuthResults, LinkInfo, ParsedEmail, ReceivedHop
from .textutil import one_line, strip_controls

# Limits keep a hostile file from stalling the checker. Real mail stays far below them.
MAX_BODY_CHARS = 1_000_000
MAX_ADDRESS_CHARS = 1_000
DANGEROUS_SCHEMES = ("javascript", "data", "vbscript", "file")
DISPLAY_HEADERS = (
    "From", "Reply-To", "Return-Path", "To", "Subject", "Date", "Message-ID",
    "Authentication-Results",
)  # fmt: skip


def parse_email(data: bytes) -> ParsedEmail:
    if not data or not data.strip():
        raise ValueError("The file is empty.")
    msg = message_from_bytes(data.lstrip(b"\r\n \t"))

    text_body, html_body, attachments = _read_parts(msg)
    html = _read_html(html_body)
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
        links=_collect_links(text_body, html),
        attachments=attachments,
        headers=_display_headers(msg),
    )


# --- headers ---------------------------------------------------------------


def _decode(value: object) -> str:
    raw = str(value)
    try:
        raw = str(make_header(decode_header(raw)))
    except Exception:  # broken encodings are common in spam; keep the raw text
        pass
    return one_line(raw.encode("utf-8", "replace").decode("utf-8"))


def _header(msg: Message, name: str) -> str:
    value = msg.get(name)
    return "" if value is None else _decode(value)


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
    values = msg.get_all("Authentication-Results", [])
    if not values:
        return AuthResults()
    # Your own mail server adds its header on top. Lower ones may be forged by the sender.
    text = re.sub(r"\([^()]*\)", " ", one_line(str(values[0]))).lower()
    found: Dict[str, List[str]] = {"spf": [], "dkim": [], "dmarc": []}
    for method, verdict in re.findall(r"(?:^|[;\s])(spf|dkim|dmarc)\s*=\s*([a-z]+)", text):
        found[method].append("pass" if verdict == "bestguesspass" else verdict)

    def pick(method: str) -> Optional[str]:
        verdicts = found[method]
        # Mail can carry several DKIM signatures; one valid signature is enough.
        return "pass" if "pass" in verdicts else (verdicts[0] if verdicts else None)

    return AuthResults(pick("spf"), pick("dkim"), pick("dmarc"), header_present=True)


# --- body and attachments --------------------------------------------------


def _read_parts(msg: Message) -> Tuple[str, str, List[AttachmentInfo]]:
    text: List[str] = []
    html: List[str] = []
    attachments: List[AttachmentInfo] = []
    for part in msg.walk():
        filename = _filename(part)
        is_attachment = part.get_content_disposition() == "attachment" or bool(filename)
        if part.is_multipart():
            if is_attachment and part.get_content_type() == "message/rfc822":
                attachments.append(AttachmentInfo(filename or "(unnamed)", "message/rfc822"))
            continue
        payload = _payload(part)
        kind = part.get_content_type()
        if is_attachment:
            attachments.append(AttachmentInfo(filename or "(unnamed)", kind, len(payload)))
        elif kind == "text/plain":
            text.append(_to_text(payload, part))
        elif kind == "text/html":
            html.append(_to_text(payload, part))
    return (
        "\n\n".join(text)[:MAX_BODY_CHARS],
        "\n".join(html)[:MAX_BODY_CHARS],
        attachments,
    )


def _filename(part: Message) -> str:
    try:
        name = part.get_filename()
    except Exception:
        name = None
    return _decode(name) if name else ""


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
    for charset in (declared, "utf-8"):
        try:
            if charset:
                return strip_controls(payload.decode(charset))
        except (LookupError, UnicodeError, ValueError):
            continue
    return strip_controls(payload.decode("latin-1"))


# --- HTML ------------------------------------------------------------------

_BLOCKS = frozenset("p div br tr li table h1 h2 h3 h4 h5 h6 ul ol hr section article form".split())
_HIDDEN = frozenset(("style", "script", "title", "noscript"))


class _HtmlReader(HTMLParser):
    """Collects what a reader would see, plus where each link really goes."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.all_text: List[str] = []
        self.loose_text: List[str] = []  # text outside links, searched for bare URLs
        self.anchors: List[Tuple[str, str]] = []
        self.has_form = False
        self._hidden = 0
        self._href: Optional[str] = None
        self._label: List[str] = []

    @property
    def visible_text(self) -> str:
        text = re.sub(r"[ \t\xa0]+", " ", "".join(self.all_text))
        return re.sub(r"\s*\n\s*\n\s*", "\n\n", text).strip()

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        values = {k: v or "" for k, v in attrs}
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
        elif tag == "input" and values.get("type", "").lower() == "password":
            self.has_form = True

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
        while url and url[-1] in ")]}" and url.count(url[-1]) > url.count("([{"[")]}".index(url[-1])]):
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
