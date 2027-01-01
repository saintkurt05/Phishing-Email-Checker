"""Exports an AnalysisReport as JSON or Markdown, and masks personal details in it."""

from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import replace
from typing import Callable, Dict, Iterable, List, Optional, Pattern, Set
from urllib.parse import quote, unquote

from .domains import find_brand_in_name
from .i18n import category_label, level_label, severity_label
from .models import (
    Address,
    AnalysisReport,
    AttachmentInfo,
    Category,
    LinkInfo,
    ParsedEmail,
    ReceivedHop,
    RedFlag,
)
from .textutil import clip, defang, defang_text
from .ui_strings import file_type_label, text

__all__ = ["defang", "redact_report", "to_json", "to_markdown"]


# --- redaction -------------------------------------------------------------
#
# Best effort. It finds email addresses, phone numbers, long numbers, and names that appear in
# the address headers or after a greeting. It cannot know that other words are personal, such
# as a street address, or a name that is only mentioned in the message.
#
# What is kept on purpose, because the verdict makes no sense without it:
# - the domain of every address, host names and IP addresses;
# - the sender name, when a flag says it claims to be a brand. That name was chosen by the
#   sender to imitate a company, so it is evidence. Addresses and numbers in it are still masked.

_HIDDEN, _PHONE, _NUMBER = "[redacted]", "[phone]", "[number]"
_MAX_NAMES = 30
_MAX_SECRETS = 5000
_BRAND_CLAIMS = ("display_name_spoof", "brand_from_free_mail")
_RECIPIENT_HEADERS = ("to", "cc", "bcc", "delivered-to", "x-original-to")
_PEOPLE_HEADERS = ("from", "sender", "reply-to", "return-path") + _RECIPIENT_HEADERS

# Every repeat below is either bounded or cannot fail after it, so time grows with length only.
_WEB_URL = re.compile(r"(?:\b(?:h(?:tt|xx)ps?|ftp)://|\bwww\.)[^\s<>\"']+", re.IGNORECASE)
_DATA_URL = re.compile(r"\b(data:[\w/+.;=-]{0,100},)[^\s<>\"']+", re.IGNORECASE)
# The part after the @ is optional so that a long run without one is read once, not rescanned.
_ADDRESS = re.compile(
    r"(\"[^\"@\n<>]{1,64}\"(?=@)|[^\s@<>()\[\]{}:;,\"\\|/?&#]+)"
    r"(?:@(\[[^\]\s]{1,60}\]|[\w-]+(?:(?:\.|\[\.\])[\w-]+)*))?"
)
_ENCODED_AT = re.compile(r"%(?:25)*40")
# In "smtp.mailfrom=ana@example.com" the first part is a label, not part of the address.
_FIELD_LABEL = re.compile(
    r"(?:(?:smtp|header|policy)\.[a-z]+|envelope-from|e-?mail|from|to|user|rcpt)=", re.IGNORECASE
)
_MONTH = r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]{0,6}"
_DAY, _MONTH_NO, _YEAR = r"(?:0?[1-9]|[12]\d|3[01])", r"(?:0?[1-9]|1[0-2])", r"(?:19|20)\d\d"
_OCTET = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
_KEEP_NUMBER = re.compile(
    rf"(?<![\d.]){_OCTET}(?:\.{_OCTET}){{3}}(?!\.?\d)"  # IP address
    rf"|(?<!\d){_OCTET}(?:-{_OCTET}){{3}}(?=\.[a-z])"  # host name made from an IP address
    rf"|(?<!\d){_YEAR}([-/.]){_MONTH_NO}\1{_DAY}(?!\d)"
    rf"|(?<!\d)(?:{_DAY}([-/.]){_MONTH_NO}|{_MONTH_NO}([-/.]){_DAY})[-/.]{_YEAR}(?!\d)"
    rf"|(?<!\d){_DAY} {_MONTH} {_YEAR}(?!\d)"
    rf"|\b{_MONTH} {_DAY},? {_YEAR}(?!\d)",
    re.IGNORECASE,
)
_DIGITS = re.compile(r"\+?\(?\d(?:[ \t\xa0.()\u2010-\u2015\u200b-\u200f\u2060-]{0,3}\d)*")
_LOCAL_PHONE = re.compile(r"(?:09\d{9}|(?:00)?639\d{9}|9\d{9}|0[2-8]\d{7,9})")
_NAME_WORD = re.compile(r"[^\W_]+(?:['\u2019][^\W_]+)*")
_CAPITAL_WORD = r"[^\W\d_a-z][^\W\d_]{0,40}(?:['\u2019.-][^\W\d_]{1,40})?"
_GREETING = re.compile(
    r"\b((?i:dear|hi|hello|hey|good (?:day|morning|afternoon|evening)|mahal (?:na|kong)|"
    r"k[au]musta)[ \t]+(?:(?i:mr|mrs|ms|sir|ma'am|madam|gng?)\.?[ \t]+)?)"
    rf"({_CAPITAL_WORD}(?:[ \t]+{_CAPITAL_WORD}){{0,3}})"
)
_GENERIC_WORDS = frozenset(
    "customer client user member subscriber valued loyal sir madam ma'am mr mrs ms account "
    "accountholder cardholder holder friend friends recipient recipients team all everyone "
    "beneficiary winner applicant employee colleague student parent guest shopper seller buyer "
    "partner supplier kliyente kostumer po the and email mail support undisclosed".split()
)
_PERSONAL_KEYS = frozenset(
    "email mail emailaddress name fname lname firstname lastname fullname user username userid "
    "uid phone phoneno phonenumber mobile mobileno mobilenumber msisdn tel cell account accountno "
    "accountnumber acct acctno card cardno cardnumber recipient rcpt customer customerid".split()
)
_MASKED_ADDRESS = re.compile(r"[^\s@]?\*\*\*@[\w.-]+")


def redact_report(report: AnalysisReport) -> AnalysisReport:
    """Return a copy with personal details masked. The original report is never changed.

    Best effort: it can miss some, so the result should be read before it is shared.
    """
    if report.redacted:
        return replace(report)
    masker = _Masker(report)
    # The email goes first: the flags quote shortened pieces of what is found in it.
    email = _redact_email(report.email, masker)
    return replace(
        report,
        source="stdin" if report.source == "stdin" else "email.eml",  # often a name or subject
        summary=masker.sentence(report.summary),
        flags=[_redact_flag(flag, masker) for flag in report.flags],
        category_scores=dict(report.category_scores),
        email=email,
        redacted=True,
    )


def _redact_email(email: ParsedEmail, masker: _Masker) -> ParsedEmail:
    def address(value: Address) -> Address:
        return replace(
            value, display_name=masker.name(value.display_name), email=masker.text(value.email)
        )

    def hop(value: ReceivedHop) -> ReceivedHop:
        return replace(
            value,
            raw=masker.text(value.raw),
            helo=masker.text(value.helo),
            reverse_dns=masker.text(value.reverse_dns),
        )

    def link(value: LinkInfo) -> LinkInfo:
        return replace(
            value,
            url=masker.link(value.url),
            text=masker.text(value.text),
            found_in=masker.text(value.found_in),
            reasons=[masker.sentence(reason) for reason in value.reasons],
            reason_ids=list(value.reason_ids),
        )

    def attachment(value: AttachmentInfo) -> AttachmentInfo:
        return replace(
            value,
            filename=masker.text(value.filename),
            content_type=masker.text(value.content_type),
            reasons=[masker.sentence(reason) for reason in value.reasons],
            reason_ids=list(value.reason_ids),
            magic_bytes=b"",  # can be the first words of a text file
            text_snippet="",
        )

    return replace(
        email,
        raw_headers=[(masker.text(name), masker.text(value)) for name, value in email.raw_headers],
        headers={name: masker.text(value) for name, value in email.headers.items()},
        subject=masker.text(email.subject),
        date=masker.text(email.date),
        sender=address(email.sender),
        reply_to=address(email.reply_to),
        return_path=address(email.return_path),
        to=masker.text(email.to),
        received=[hop(item) for item in email.received],
        auth=replace(email.auth),
        text_body=masker.text(email.text_body),
        html_body="",  # source code can hide details in many encodings, and nothing shows it
        visible_text=masker.text(email.visible_text),
        links=[link(item) for item in email.links],
        attachments=[attachment(item) for item in email.attachments],
    )


def _redact_flag(flag: RedFlag, masker: _Masker) -> RedFlag:
    # why_it_matters is always our own fixed text, and one of them shows an example address.
    return replace(
        flag,
        title=masker.sentence(flag.title),
        explanation=masker.sentence(flag.explanation),
        evidence=[masker.quote(item) for item in flag.evidence],
        params={key: masker.quote(value) for key, value in flag.params.items()},
    )


def _never_raises(method: Callable[[_Masker, str], str]) -> Callable[[_Masker, str], str]:
    """If masking fails on a hostile value, hide all of it."""

    def wrapped(self: _Masker, value: str) -> str:
        try:
            return method(self, value)
        except Exception:
            return _HIDDEN

    return wrapped


class _Masker:
    """Masks text from one email, using the names found in its address headers."""

    def __init__(self, report: AnalysisReport) -> None:
        email = report.email
        claims_brand = any(flag.id in _BRAND_CLAIMS for flag in report.flags)
        self._brand_name = _words(email.sender.display_name) if claims_brand else []
        self._secrets: Set[str] = set()
        self._names: List[str] = []
        phrases: List[List[str]] = []  # matched in any letter case
        single: Set[str] = set()  # one word can be an ordinary word, so the case must match

        def add(name: str, recipient: bool) -> None:
            words = _words(name)
            if not words or "*" in name or "@" in name or words == self._brand_name:
                return
            if len(self._names) >= _MAX_NAMES:
                return
            self._names.append(" ".join(name.split()))
            if len(words) > 1:
                phrases.append(words)
                if "," in name:  # "Dela Cruz, Ana" is also written "Ana Dela Cruz"
                    last, _, first = name.partition(",")
                    phrases.append(_words(first) + _words(last))
            if len(words) == 1 or recipient:
                single.update(
                    word
                    for word in words
                    if len(word) > 2
                    and word.lower() not in _GENERIC_WORDS
                    and (len(words) == 1 or not find_brand_in_name(word, ""))
                )

        for header, value in email.raw_headers or list(email.headers.items()):
            kind = header.lower()
            if kind not in _PEOPLE_HEADERS:
                continue
            recipient = kind in _RECIPIENT_HEADERS
            for name in _names_in(value):
                add(name, recipient)
            if recipient:
                for match in _ADDRESS.finditer(value[:2000]):
                    local = match.group(1)
                    # "ana.cruz" or "ana88" is a person; "info" is just a word.
                    if match.group(2) and len(local) > 3 and re.search(r"[._\d-]", local):
                        phrases.append(re.findall(r"[^\W_]+", local))
        for person in (email.sender, email.reply_to, email.return_path):
            add(person.display_name, False)
        self._phrases = _any_of(phrases[: 2 * _MAX_NAMES], re.IGNORECASE)
        self._single = _any_of(([word] for word in sorted(single)[: 2 * _MAX_NAMES]), 0)

    # Text taken from the email
    @_never_raises
    def text(self, value: str) -> str:
        return self._text(value, 0)

    @_never_raises
    def link(self, value: str) -> str:
        if value[:5].lower() == "data:":
            return "data:" + _HIDDEN
        return self._text(value, 0)

    # Text taken from the email, possibly cut short with "..."
    @_never_raises
    def quote(self, value: str) -> str:
        return self._text(self._mask_cut_ends(value), 0)

    # Our own sentences: a lone name could be one of our words, so only full names are masked
    @_never_raises
    def sentence(self, value: str) -> str:
        return self._text(self._mask_cut_ends(value), 0, own=True)

    @_never_raises
    def name(self, value: str) -> str:
        if not _words(value) or _words(value) == self._brand_name:
            return self._text(value, 0)
        if "@" in value:
            return self._text(value, 0)
        return _mask_name(value)

    def _text(self, value: str, depth: int, own: bool = False) -> str:
        if depth > 4:
            return _HIDDEN
        value = _DATA_URL.sub(lambda m: m.group(1) + _HIDDEN, value)
        done: List[str] = []
        position = 0
        for match in _WEB_URL.finditer(value):
            done.append(self._plain(value[position : match.start()], own))
            done.append(self._url(match.group(), depth))
            position = match.end()
        done.append(self._plain(value[position:], own))
        return "".join(done)

    def _plain(self, value: str, own: bool) -> str:
        """Addresses first, so that their domains are left alone by the other rules."""
        done: List[str] = []
        position = 0
        for match in _ADDRESS.finditer(value):
            local, domain = match.group(1), match.group(2)
            at = "@"
            if domain is None:
                encoded = _ENCODED_AT.search(local)
                if not encoded:
                    continue
                at, domain = encoded.group(), local[encoded.end() :]
                local = local[: encoded.start()]
            done.append(self._loose(value[position : match.start()], own))
            done.append(self._mask_local(local, domain) + at + domain)
            position = match.end()
        done.append(self._loose(value[position:], own))
        return "".join(done)

    def _mask_local(self, local: str, domain: str) -> str:
        label = _FIELD_LABEL.match(local)
        prefix = label.group() if label else ""
        core = local[len(prefix) :]
        if not core or core.endswith("***"):
            return local
        name = core.lstrip("'`*.-=_~\"")
        self._remember(name)
        self._remember(f"{name}@{domain}")
        # Mailing lists write "bounce+ana=example.com@list": hide all of it.
        keep = name[:1] if len(name) > 1 and not re.search(r"[=%]", name) else ""
        return prefix + keep + "***"

    def _loose(self, value: str, own: bool) -> str:
        if not value:
            return value
        if not own:
            value = _GREETING.sub(_mask_greeting, value)
        if self._phrases:
            value = self._phrases.sub(lambda m: _mask_name(m.group()), value)
        if self._single and not own:
            value = self._single.sub(lambda m: _mask_name(m.group()), value)
        done: List[str] = []
        position = 0
        for match in _KEEP_NUMBER.finditer(value):
            done += [_DIGITS.sub(_mask_digits, value[position : match.start()]), match.group()]
            position = match.end()
        done.append(_DIGITS.sub(_mask_digits, value[position:]))
        return "".join(done)

    def _url(self, url: str, depth: int) -> str:
        match = re.match(r"(?is)((?:[a-z]+://)?)([^/?#]*)(.*)", url)
        if not match:
            return _HIDDEN
        scheme, host, rest = match.groups()
        if "@" in host:
            user, _, host = host.rpartition("@")
            host = f"{_mask_url_user(user)}@{host}"
        pieces = re.split(r"([/?&;#,|]+)", rest)
        pieces[::2] = [self._url_piece(piece, depth) for piece in pieces[::2]]
        return scheme + host + "".join(pieces)

    def _url_piece(self, piece: str, depth: int) -> str:
        key, equals, value = piece.partition("=")
        if not equals or not value:
            return self._url_value(piece, depth)
        masked = self._url_value(value, depth)
        if re.sub(r"[\W_]", "", key).lower() in _PERSONAL_KEYS and not _MASKED_ADDRESS.fullmatch(
            unquote(masked)
        ):
            self._remember(value)
            masked = _HIDDEN
        return f"{self._url_value(key, depth)}={masked}"

    def _url_value(self, value: str, depth: int) -> str:
        if not value:
            return value
        # Tracking links often carry the recipient's address as Base64 or hex.
        for part in value.rstrip("=")[:4096].split("."):
            decoded = _decode_token(part)
            if decoded and self._text(decoded, depth + 1) != decoded:
                self._remember(value)
                return _HIDDEN
        plain = value
        for _ in range(3):
            plain = unquote(plain)
        masked = self._text(plain, depth + 1)
        if masked == plain:
            return value
        self._remember(value)
        return quote(masked, safe="*[]@+:") if "%" in value else masked

    def _remember(self, value: str) -> None:
        if len(value) > 2 and len(self._secrets) < _MAX_SECRETS:
            self._secrets.add(value)

    def _mask_cut_ends(self, value: str) -> str:
        """Evidence is shortened with "...", which can cut a detail in half and hide its shape."""
        parts = value.split("...")
        for index, part in enumerate(parts[:-1]):
            tail = re.split(r"[\s/?&=;#\"'<>:,()|]", part[-300:])[-1]
            if len(tail) > 2 and any(secret.startswith(tail) for secret in self._secrets):
                parts[index] = part[: -len(tail)] + "***"
                continue
            for name in self._names:
                cut = next(
                    (size for size in range(len(name) - 1, 3, -1) if part.endswith(name[:size])), 0
                )
                if cut:
                    parts[index] = part[:-cut] + _mask_name(name[:cut])
                    break
        return "...".join(parts)


def _names_in(value: str) -> List[str]:
    """Display names in an address header, including unquoted ones that contain a comma."""
    names = re.findall(r"\(([^()]{2,100})\)", value[:10_000])
    for chunk in re.split(r"<[^<>]*>", value[:10_000])[:-1]:
        parts = [part for part in chunk.split(",") if "@" not in part]
        names.append(",".join(parts).strip(" ,;\"'"))
    return names


def _words(name: str) -> List[str]:
    return _NAME_WORD.findall(name[:200])[:8]


def _any_of(phrases: Iterable[List[str]], flags: int) -> Optional[Pattern[str]]:
    """Matches any of these names, also when written as "Ana_Cruz" or "AnaCruz"."""
    options = {r"[\s._,+-]{0,3}".join(map(re.escape, words)) for words in phrases if words}
    if not options:
        return None
    longest_first = sorted(options, key=lambda option: (-len(option), option))
    return re.compile(rf"(?<![^\W_])(?:{'|'.join(longest_first)})(?![^\W_])", flags)


def _mask_name(name: str) -> str:
    return _NAME_WORD.sub(lambda m: (m.group()[0] if len(m.group()) > 1 else "") + "***", name)


def _mask_greeting(match: re.Match[str]) -> str:
    if any(word.lower() in _GENERIC_WORDS for word in re.split(r"[ \t-]+", match.group(2))):
        return match.group()
    return match.group(1) + _mask_name(match.group(2))


def _mask_digits(match: re.Match[str]) -> str:
    found = match.group()
    digits = re.sub(r"\D", "", found)
    international = found.startswith("+") and len(digits) >= 7
    if len(digits) < 8 and not international:
        return found
    opening = "(" if found.startswith("(") and ")" not in found else ""
    phone = international or _LOCAL_PHONE.fullmatch(digits)
    return opening + (_PHONE if phone else _NUMBER)


def _mask_url_user(user: str) -> str:
    """Text before an @ in a link. A website name there is a disguise, so it stays visible."""
    shown = re.match(r"(?i)(?:[\w-]+(?:\.|\[\.\]))+(?:com|net|org|ph|gov|edu)(?![\w.-])", user)
    if not shown:
        return "***"
    return shown.group() + ("***" if shown.end() < len(user) else "")


def _decode_token(token: str) -> str:
    """Readable text hidden in a Base64 or hex token, or ""."""
    if len(token) < 8 or not re.fullmatch(r"[A-Za-z0-9_+-]+", token):
        return ""
    if len(token) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", token):
        candidates: List[Callable[[], bytes]] = [lambda: bytes.fromhex(token)]
    else:
        candidates = []
    if len(token) % 4 != 1:
        padded = token.replace("-", "+").replace("_", "/") + "=" * (-len(token) % 4)
        candidates.append(lambda: base64.b64decode(padded, validate=True))
    for decode in candidates:
        try:
            decoded = decode().decode("utf-8")
        except (binascii.Error, ValueError):
            continue
        if decoded.isprintable():
            return decoded
    return ""


# --- exports ---------------------------------------------------------------


def to_json(report: AnalysisReport) -> str:
    """Machine-readable report. Link URLs are kept exactly as found, so treat them with care."""
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def _code(value: str, limit: int = 200) -> str:
    """Email content goes into code spans, so it cannot become links, images or HTML."""
    return "`" + (clip(defang_text(value), limit).replace("`", "'") or "(empty)") + "`"


def to_markdown(report: AnalysisReport) -> str:
    email, lang = report.email, report.lang
    missing = text("not_reported", lang)
    checks: Dict[str, Optional[str]] = {
        "SPF": email.auth.spf,
        "DKIM": email.auth.dkim,
        "DMARC": email.auth.dmarc,
    }
    level = level_label(report.level, lang)
    lines: List[str] = [
        f"# {text('report_title', lang)}",
        "",
        f"**{text('risk_line', lang, level=level, score=report.score)}**",
        "",
        report.summary,
        "",
    ]
    for flag in report.critical_flags:
        lines += [f"**{text('critical_warning', lang)}: {_plain(flag.title)}**", ""]
    if report.redacted:
        lines += [f"*{text('redacted_note', lang)}*", ""]
    lines += [
        f"- {text('file', lang)}: {_code(report.source)}",
        f"- {text('subject', lang)}: {_code(email.subject)}",
        f"- {text('from', lang)}: {_code(email.headers.get('From', ''))}",
        f"- {text('date', lang)}: {_code(email.date)}",
        f"- {text('identity_checks', lang)}: "
        + ", ".join(f"{name} {verdict or missing}" for name, verdict in checks.items()),
        "",
        f"## {text('score_by_category', lang)}",
        "",
        f"| {text('category', lang)} | {text('points', lang)} |",
        "| --- | ---: |",
    ]
    lines += [
        f"| {category_label(c, lang)} | {report.category_scores.get(c, 0)} |" for c in Category
    ]
    lines += ["", f"## {text('red_flags', lang)}", ""]
    if not report.flags:
        lines += [text("no_flags", lang) + ".", ""]
    for category in Category:
        flags = report.flags_in(category)
        if not flags:
            continue
        lines += [f"### {category_label(category, lang)}", ""]
        for flag in flags:
            critical = f"{text('critical', lang).upper()}: " if flag.critical else ""
            severity = severity_label(flag.severity, lang).lower()
            lines += [
                f"#### {critical}{_plain(flag.title)} ({severity}, +{flag.points})",
                "",
                _plain(flag.explanation),
                "",
            ]
            if flag.critical:
                lines += [f"**{text('critical_note', lang)}**", ""]
            lines += [f"**{text('why_it_matters', lang)}:** {flag.why_it_matters}", ""]
            lines += [f"- {_code(item)}" for item in flag.evidence]
            lines.append("")
    if email.links:
        lines += [f"## {text('links_found', lang)}", "", text("links_altered", lang), ""]
        for link in email.links:
            verdict = "; ".join(link.reasons) or text("nothing_suspicious", lang)
            origin = ""
            if link.source == "qr":
                origin = f" ({text('qr_found_in', lang)}: {_code(link.found_in)})"
            lines.append(f"- {_code(defang(link.url))}{origin}: {_plain(verdict)}")
        lines.append("")
    if email.attachments:
        lines += [f"## {text('attachments', lang)}", ""]
        for item in email.attachments:
            size = text("size_bytes", lang, size=item.size)
            verdict = "; ".join(item.reasons) or text("nothing_risky", lang)
            real_type = file_type_label(item.detected_type, lang)
            if real_type:
                verdict += f". {text('real_type', lang)}: {real_type}"
            lines.append(f"- {_code(item.filename)} ({size}): {_plain(verdict)}")
        lines.append("")
    lines += ["---", "", text("disclaimer", lang), ""]
    return "\n".join(lines)


def _plain(value: str) -> str:
    """Our own sentences can quote parts of the email, so neutralize Markdown in them."""
    for char in "\\`*_[]<>|#!":
        value = value.replace(char, "\\" + char)
    # A bare address such as bank.com would be auto-linked by some viewers.
    return value.replace("://", ":\u200b//").replace("www.", "www\u200b.").replace("@", "@\u200b")
