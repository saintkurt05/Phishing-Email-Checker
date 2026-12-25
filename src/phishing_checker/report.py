"""Exports an AnalysisReport as JSON or Markdown."""

from __future__ import annotations

import json
from typing import List

from .models import AnalysisReport, Category
from .textutil import clip, defang, defang_text

__all__ = ["defang", "to_json", "to_markdown"]


def to_json(report: AnalysisReport) -> str:
    """Machine-readable report. Link URLs are kept exactly as found, so treat them with care."""
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def _code(value: str, limit: int = 200) -> str:
    """Email content goes into code spans, so it cannot become links, images or HTML."""
    return "`" + (clip(defang_text(value), limit).replace("`", "'") or "(empty)") + "`"


def to_markdown(report: AnalysisReport) -> str:
    email = report.email
    auth = email.auth
    lines: List[str] = [
        "# Phishing check report",
        "",
        f"**Risk: {report.level.value} ({report.score}/100)**",
        "",
        report.summary,
        "",
        f"- File: {_code(report.source)}",
        f"- Subject: {_code(email.subject)}",
        f"- From: {_code(email.headers.get('From', ''))}",
        f"- Date: {_code(email.date)}",
        f"- Identity checks: SPF {auth.spf or 'not reported'}, "
        f"DKIM {auth.dkim or 'not reported'}, DMARC {auth.dmarc or 'not reported'}",
        "",
        "## Score by category",
        "",
        "| Category | Points |",
        "| --- | ---: |",
    ]
    lines += [f"| {c.label} | {report.category_scores.get(c, 0)} |" for c in Category]
    lines += ["", "## Red flags", ""]
    if not report.flags:
        lines += ["No red flags found.", ""]
    for category in Category:
        flags = report.flags_in(category)
        if not flags:
            continue
        lines += [f"### {category.label}", ""]
        for flag in flags:
            title, explanation = _plain(flag.title), _plain(flag.explanation)
            lines += [
                f"#### {title} ({flag.severity.value}, +{flag.points})",
                "",
                explanation,
                "",
                f"**Why it matters:** {flag.why_it_matters}",
                "",
            ]
            lines += [f"- {_code(item)}" for item in flag.evidence]
            lines.append("")
    if email.links:
        lines += ["## Links found", "", "Addresses are altered so they cannot be clicked.", ""]
        for link in email.links:
            verdict = "; ".join(link.reasons) if link.reasons else "nothing suspicious found"
            lines.append(f"- {_code(defang(link.url))}: {_plain(verdict)}")
        lines.append("")
    if email.attachments:
        lines += ["## Attachments", ""]
        for item in email.attachments:
            verdict = "; ".join(item.reasons) if item.reasons else "no risky file type found"
            lines.append(f"- {_code(item.filename)} ({item.size} bytes): {verdict}")
        lines.append("")
    lines += ["---", "", "Automated check. A low score does not prove that an email is safe.", ""]
    return "\n".join(lines)


def _plain(text: str) -> str:
    """Our own sentences can quote parts of the email, so neutralize Markdown in them."""
    for char in "\\`*_[]<>|#!":
        text = text.replace(char, "\\" + char)
    # A bare address such as bank.com would be auto-linked by some viewers.
    return text.replace("://", ":\u200b//").replace("www.", "www\u200b.").replace("@", "@\u200b")
