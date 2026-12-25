"""Phishing Email Checker: explains the red flags in an .eml file in plain language."""

from __future__ import annotations

__version__ = "0.1.0"

from .analyzer import analyze_bytes, analyze_file
from .models import (
    Address,
    AnalysisReport,
    AttachmentInfo,
    AuthResults,
    Category,
    LinkInfo,
    ParsedEmail,
    RedFlag,
    RiskLevel,
    Severity,
)
from .report import defang, to_json, to_markdown

__all__ = [
    "Address",
    "AnalysisReport",
    "AttachmentInfo",
    "AuthResults",
    "Category",
    "LinkInfo",
    "ParsedEmail",
    "RedFlag",
    "RiskLevel",
    "Severity",
    "analyze_bytes",
    "analyze_file",
    "defang",
    "to_json",
    "to_markdown",
]
