"""Adds up red-flag points into a 0-100 score and a Low / Medium / High level."""

from __future__ import annotations

from typing import Dict, Iterable, Tuple

from .models import Category, RedFlag, RiskLevel

MEDIUM_FROM = 25
HIGH_FROM = 60

# No single category can decide the result alone, so many small signs of one kind
# (for example ten odd links) do not outweigh everything else.
CATEGORY_CAPS: Dict[Category, int] = {
    Category.SENDER: 40,
    Category.AUTHENTICATION: 30,
    Category.LINKS: 40,
    Category.CONTENT: 30,
    Category.ATTACHMENTS: 40,
}

_SUMMARIES: Dict[RiskLevel, str] = {
    RiskLevel.LOW: (
        "We found few or no warning signs. This is not a guarantee, so stay careful with links "
        "and requests for personal details."
    ),
    RiskLevel.MEDIUM: (
        "Some things in this email do not add up. Do not click or reply until you have checked "
        "with the company through its official app or website."
    ),
    RiskLevel.HIGH: (
        "This email shows several strong signs of phishing. Do not click its links, open its "
        "attachments or reply."
    ),
}


def level_for(score: int) -> RiskLevel:
    if score >= HIGH_FROM:
        return RiskLevel.HIGH
    return RiskLevel.MEDIUM if score >= MEDIUM_FROM else RiskLevel.LOW


def summary_for(level: RiskLevel) -> str:
    return _SUMMARIES[level]


def score_flags(flags: Iterable[RedFlag]) -> Tuple[int, Dict[Category, int]]:
    """Return the total score and the capped points per category."""
    totals = {category: 0 for category in Category}
    for flag in flags:
        totals[flag.category] += flag.points
    capped = {c: min(points, CATEGORY_CAPS[c]) for c, points in totals.items()}
    return min(100, sum(capped.values())), capped
