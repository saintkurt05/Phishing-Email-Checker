"""The pipeline: parse, run every detector, score."""

from __future__ import annotations

from pathlib import Path
from typing import List, Union

from .detectors import ALL_DETECTORS
from .models import AnalysisReport, RedFlag
from .parser import parse_email
from .scoring import level_for, score_flags, summary_for


def analyze_bytes(data: bytes, source: str = "email.eml") -> AnalysisReport:
    """Analyze raw .eml content. Raises ValueError if it is empty."""
    email = parse_email(data)
    flags: List[RedFlag] = [flag for detect in ALL_DETECTORS for flag in detect(email)]
    flags.sort(key=lambda f: -f.points)
    score, category_scores = score_flags(flags)
    level = level_for(score)
    return AnalysisReport(
        source=source,
        score=score,
        level=level,
        summary=summary_for(level),
        flags=flags,
        category_scores=category_scores,
        email=email,
    )


def analyze_file(path: Union[str, Path]) -> AnalysisReport:
    path = Path(path)
    return analyze_bytes(path.read_bytes(), source=path.name)
