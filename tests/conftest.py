"""Shared helpers. Every test email is built in memory and nothing touches the network."""

from __future__ import annotations

from email.message import EmailMessage
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

import pytest

from phishing_checker import AnalysisReport, analyze_bytes

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"

PASS_AUTH = (
    "mx.example.com; spf=pass smtp.mailfrom=shop.example.com; "
    "dkim=pass header.d=shop.example.com; dmarc=pass header.from=shop.example.com"
)
CLEAN_HOP = (
    "from mail.shop.example.com (mail.shop.example.com [192.0.2.25]) "
    "by mx.example.com with ESMTP id CLEAN; Thu, 5 Nov 2026 09:14:02 +0800"
)
CLEAN_TEXT = "Hi Sample Reader,\n\nOur store opens at nine this week.\n"


def make_eml(
    *,
    from_: Optional[str] = '"Sample Shop" <news@shop.example.com>',
    reply_to: Optional[str] = None,
    return_path: Optional[str] = "<news@shop.example.com>",
    auth: Sequence[str] = (PASS_AUTH,),
    received: Sequence[str] = (CLEAN_HOP,),
    subject: str = "Store hours",
    text: Optional[str] = CLEAN_TEXT,
    html: Optional[str] = None,
    attachments: Sequence[Tuple[str, bytes]] = (),
) -> bytes:
    """Build a clean email; each argument swaps in one part. None leaves that part out."""
    headers: List[str] = []
    if return_path is not None:
        headers.append(f"Return-Path: {return_path}")
    headers += [f"Received: {hop}" for hop in received]
    headers += [f"Authentication-Results: {result}" for result in auth]
    if from_ is not None:
        headers.append(f"From: {from_}")
    if reply_to is not None:
        headers.append(f"Reply-To: {reply_to}")
    headers += [
        "To: reader@example.org",
        f"Subject: {subject}",
        "Date: Thu, 5 Nov 2026 09:14:00 +0800",
    ]

    body = EmailMessage()
    if text is not None:
        body.set_content(text)
    if html is not None:
        if text is None:
            body.set_content(html, subtype="html")
        else:
            body.add_alternative(html, subtype="html")
    for filename, content in attachments:
        body.add_attachment(
            content, maintype="application", subtype="octet-stream", filename=filename
        )
    return "\n".join(headers).encode("utf-8") + b"\n" + body.as_bytes()


@pytest.fixture
def build_eml() -> Callable[..., bytes]:
    return make_eml


@pytest.fixture
def analyze() -> Callable[..., AnalysisReport]:
    """analyze(text=..., from_=...) builds an email from parts and returns its report."""

    def _analyze(**parts: object) -> AnalysisReport:
        return analyze_bytes(make_eml(**parts))  # type: ignore[arg-type]

    return _analyze


@pytest.fixture
def flag_ids(analyze: Callable[..., AnalysisReport]) -> Callable[..., Dict[str, int]]:
    """Like analyze, but returns {flag id: points}."""

    def _flag_ids(**parts: object) -> Dict[str, int]:
        return {flag.id: flag.points for flag in analyze(**parts).flags}

    return _flag_ids


@pytest.fixture
def samples_dir() -> Path:
    return SAMPLES_DIR
