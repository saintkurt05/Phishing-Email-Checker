"""Shared data structures. Every other module (detectors, CLI, web UI) depends on these."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional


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
    source: str = "text"  # "text" or "html"
    reasons: List[str] = field(default_factory=list)  # short, plain-English; empty = not suspicious

    @property
    def suspicious(self) -> bool:
        return bool(self.reasons)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "url": self.url,
            "text": self.text,
            "domain": self.domain,
            "source": self.source,
            "suspicious": self.suspicious,
            "reasons": list(self.reasons),
        }


@dataclass
class AttachmentInfo:
    filename: str
    content_type: str = ""
    size: int = 0  # bytes
    reasons: List[str] = field(default_factory=list)

    @property
    def suspicious(self) -> bool:
        return bool(self.reasons)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "filename": self.filename,
            "content_type": self.content_type,
            "size": self.size,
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

    def to_dict(self) -> Dict[str, Any]:
        return {
            "spf": self.spf,
            "dkim": self.dkim,
            "dmarc": self.dmarc,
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
    links: List[LinkInfo] = field(default_factory=list)
    attachments: List[AttachmentInfo] = field(default_factory=list)
    headers: Dict[str, str] = field(default_factory=dict)  # key headers for display


@dataclass
class AnalysisReport:
    source: str
    score: int  # 0-100
    level: RiskLevel
    summary: str
    flags: List[RedFlag]  # most serious first
    category_scores: Dict[Category, int]  # every category present, 0 when clean
    email: ParsedEmail

    def flags_in(self, category: Category) -> List[RedFlag]:
        return [f for f in self.flags if f.category is category]

    def has_flag(self, flag_id: str) -> bool:
        return any(f.id == flag_id for f in self.flags)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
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
