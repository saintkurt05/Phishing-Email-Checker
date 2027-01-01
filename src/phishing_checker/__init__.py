"""Phishing Email Checker: explains the red flags in an .eml file in plain language."""

from __future__ import annotations

__version__ = "2.0.0"

from .analyzer import analyze_bytes, analyze_file
from .i18n import localize_report
from .models import (
    Address,
    AnalysisReport,
    AttachmentInfo,
    AuthResults,
    Category,
    LinkInfo,
    MissingDependencyError,
    ParsedEmail,
    RedFlag,
    RiskLevel,
    Severity,
)
from .report import defang, redact_report, to_json, to_markdown

__all__ = [
    "Address",
    "AnalysisReport",
    "AttachmentInfo",
    "AuthResults",
    "Category",
    "LinkInfo",
    "MissingDependencyError",
    "ParsedEmail",
    "RedFlag",
    "RiskLevel",
    "Severity",
    "analyze_bytes",
    "analyze_file",
    "defang",
    "localize_report",
    "redact_report",
    "to_json",
    "to_markdown",
]
