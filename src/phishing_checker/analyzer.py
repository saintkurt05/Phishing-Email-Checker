"""The pipeline: parse, run every detector, score."""

from __future__ import annotations

from pathlib import Path
from typing import List, Union

from .detectors import ALL_DETECTORS
from .i18n import localize_report
from .models import AnalysisReport, RedFlag
from .parser import parse_email
from .report import redact_report
from .scoring import level_for, score_flags, summary_for


def analyze_bytes(
    data: bytes, source: str = "email.eml", *, lang: str = "en", redact: bool = False
) -> AnalysisReport:
    """Analyze raw .eml (or .msg) content. Raises ValueError if it cannot be read.

    Translation runs before redaction, so personal details in translated sentences are masked too.
    """
    email = parse_email(data)
    flags: List[RedFlag] = [flag for detect in ALL_DETECTORS for flag in detect(email)]
    flags.sort(key=lambda f: -f.points)
    score, category_scores = score_flags(flags)
    level = level_for(score)
    report = AnalysisReport(
        source=source,
        score=score,
        level=level,
        summary=summary_for(level, flags),
        flags=flags,
        category_scores=category_scores,
        email=email,
    )
    report = localize_report(report, lang)
    return redact_report(report) if redact else report


def analyze_file(
    path: Union[str, Path], *, lang: str = "en", redact: bool = False
) -> AnalysisReport:
    path = Path(path)
    return analyze_bytes(path.read_bytes(), source=path.name, lang=lang, redact=redact)
