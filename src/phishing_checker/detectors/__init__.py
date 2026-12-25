"""Each detector takes a ParsedEmail and returns the red flags it finds."""

from __future__ import annotations

from typing import Callable, List, Tuple

from ..models import ParsedEmail, RedFlag
from .attachments import check_attachments
from .authentication import check_authentication
from .content import check_content
from .links import check_links
from .sender import check_sender

Detector = Callable[[ParsedEmail], List[RedFlag]]

ALL_DETECTORS: Tuple[Detector, ...] = (
    check_sender,
    check_authentication,
    check_links,
    check_content,
    check_attachments,
)

__all__ = [
    "ALL_DETECTORS",
    "Detector",
    "check_attachments",
    "check_authentication",
    "check_content",
    "check_links",
    "check_sender",
]
