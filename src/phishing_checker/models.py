"""Shared data structures. Every other module (detectors, CLI, web UI) depends on these."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

# A flag that is decisive by itself lifts the total score to at least this (High risk).
CRITICAL_FLOOR = 60


class MissingDependencyError(ValueError):
    """An optional package is needed to read this file. The message says how to install it."""


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class RiskLevel(str, Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"


class Category(str, Enum):
    SENDER = "sender"
    AUTHENTICATION = "authentication"
    LINKS = "links"
    CONTENT = "content"
    ATTACHMENTS = "attachments"

    @property
    def label(self) -> str:
        return {
            "sender": "Sender & headers",
            "authentication": "Authentication (SPF, DKIM, DMARC)",
            "links": "Links",
            "content": "Wording",
            "attachments": "Attachments",
        }[self.value]


@dataclass
class RedFlag:
    """One warning sign, written so a non-technical reader can act on it."""

    id: str
    category: Category
    severity: Severity
    title: str
    explanation: str  # what was found in this email
    why_it_matters: str  # why scammers do this
    points: int
    evidence: List[str] = field(default_factory=list)
    # Lowest total score this flag allows, whatever the category caps say. None = no floor.
    critical_floor: Optional[int] = None
    # Values taken from the email that appear in the title or explanation, for translation.
    params: Dict[str, str] = field(default_factory=dict)

    @property
    def critical(self) -> bool:
        return self.critical_floor is not None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "category": self.category.value,
            "severity": self.severity.value,
            "title": self.title,
            "explanation": self.explanation,
            "why_it_matters": self.why_it_matters,
            "points": self.points,
            "evidence": list(self.evidence),
            "critical": self.critical,
            "critical_floor": self.critical_floor,
        }


@dataclass
class Address:
    display_name: str = ""
    email: str = ""
    domain: str = ""


@dataclass
class ReceivedHop:
    raw: str
    helo: str = ""
    reverse_dns: str = ""
    ip: str = ""
    timestamp: Optional[datetime] = None


@dataclass
class LinkInfo:
    url: str
    text: str = ""  # visible anchor text; empty for bare links in plain text
    domain: str = ""
    source: str = "text"  # "text", "html" or "qr"
    reasons: List[str] = field(default_factory=list)  # short, plain-English; empty = not suspicious
    reason_ids: List[str] = field(default_factory=list)  # flag ids, parallel to reasons
    found_in: str = ""  # for source "qr": the image file name

    @property
    def suspicious(self) -> bool:
        return bool(self.reasons)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "url": self.url,
            "text": self.text,
            "domain": self.domain,
            "source": self.source,
            "found_in": self.found_in,
            "suspicious": self.suspicious,
            "reasons": list(self.reasons),
        }


@dataclass
class AttachmentInfo:
    filename: str
    content_type: str = ""
    size: int = 0  # bytes
    reasons: List[str] = field(default_factory=list)
    reason_ids: List[str] = field(default_factory=list)  # flag ids, parallel to reasons
    magic_bytes: bytes = b""  # first 64 decoded bytes, never executed
    # What the bytes really are: "exe", "elf", "macho", "lnk", "iso", "script", "html", "svg",
    # "pdf", "png", "jpg", "gif", "webp", "zip", "ooxml", "ole", "rar", "7z", "gz"; "" = unknown
    detected_type: str = ""
    detected_mime: str = ""
    text_snippet: str = ""  # source of HTML and SVG files only, for static inspection

    @property
    def suspicious(self) -> bool:
        return bool(self.reasons)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "filename": self.filename,
            "content_type": self.content_type,
            "size": self.size,
            "detected_type": self.detected_type,
            "detected_mime": self.detected_mime,
            "magic_bytes": self.magic_bytes.hex(),
            "suspicious": self.suspicious,
            "reasons": list(self.reasons),
        }


@dataclass
class AuthResults:
    """Lower-case verdicts such as "pass", "fail", "softfail", "none"; None = not reported."""

    spf: Optional[str] = None
    dkim: Optional[str] = None
    dmarc: Optional[str] = None
    header_present: bool = False
    arc: Optional[str] = None  # verdict of the receiving server on the ARC forwarding chain

    def to_dict(self) -> Dict[str, Any]:
        return {
            "spf": self.spf,
            "dkim": self.dkim,
            "dmarc": self.dmarc,
            "arc": self.arc,
            "header_present": self.header_present,
        }


@dataclass
class ParsedEmail:
    subject: str = ""
    date: str = ""
    sender: Address = field(default_factory=Address)
    reply_to: Address = field(default_factory=Address)
    return_path: Address = field(default_factory=Address)
    to: str = ""
    received: List[ReceivedHop] = field(default_factory=list)  # newest first, as in the file
    auth: AuthResults = field(default_factory=AuthResults)
    text_body: str = ""
    html_body: str = ""
    visible_text: str = ""  # everything a reader would see, from both bodies
    has_form: bool = False
    has_credential_form: bool = False  # the form asks for a password, PIN, code or card
    links: List[LinkInfo] = field(default_factory=list)
    attachments: List[AttachmentInfo] = field(default_factory=list)
    headers: Dict[str, str] = field(default_factory=dict)  # key headers for display
    # Every header as (name, one-line value), in file order: newest first, top of file on top.
    raw_headers: List[Tuple[str, str]] = field(default_factory=list)

    def header_values(self, name: str) -> List[str]:
        """All values of one header, top of the file first."""
        return [value for key, value in self.raw_headers if key.lower() == name.lower()]


@dataclass
class AnalysisReport:
    source: str
    score: int  # 0-100
    level: RiskLevel
    summary: str
    flags: List[RedFlag]  # most serious first
    category_scores: Dict[Category, int]  # every category present, 0 when clean
    email: ParsedEmail
    lang: str = "en"
    redacted: bool = False

    @property
    def critical_flags(self) -> List[RedFlag]:
        return [f for f in self.flags if f.critical]

    def flags_in(self, category: Category) -> List[RedFlag]:
        return [f for f in self.flags if f.category is category]

    def has_flag(self, flag_id: str) -> bool:
        return any(f.id == flag_id for f in self.flags)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "lang": self.lang,
            "redacted": self.redacted,
            "risk": {"score": self.score, "level": self.level.value, "summary": self.summary},
            "category_scores": {c.value: s for c, s in self.category_scores.items()},
            "email": {
                "subject": self.email.subject,
                "headers": dict(self.email.headers),
                "authentication": self.email.auth.to_dict(),
            },
            "flags": [f.to_dict() for f in self.flags],
            "links": [link.to_dict() for link in self.email.links],
            "attachments": [a.to_dict() for a in self.email.attachments],
        }
