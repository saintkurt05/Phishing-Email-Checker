"""Adds up red-flag points into a 0-100 score and a Low / Medium / High level."""

from __future__ import annotations

from typing import Dict, Iterable, List, Tuple

from .models import Category, RedFlag, RiskLevel

MEDIUM_FROM = 25
HIGH_FROM = 60

# No pile of small signs of one kind (for example ten odd links) can decide the result alone.
# A single decisive sign can: see RedFlag.critical_floor.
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


CRITICAL_SUMMARY = (
    "This email contains something dangerous, which is enough on its own to treat it as "
    "phishing. Do not click its links, open its attachments or reply."
)


def level_for(score: int) -> RiskLevel:
    if score >= HIGH_FROM:
        return RiskLevel.HIGH
    return RiskLevel.MEDIUM if score >= MEDIUM_FROM else RiskLevel.LOW


def summary_for(level: RiskLevel, flags: Iterable[RedFlag] = ()) -> str:
    """Pass the flags too, so a High caused by one critical flag is not called "several signs"."""
    if level is RiskLevel.HIGH:
        found = list(flags)
        if any(f.critical for f in found) and sum(_capped(found).values()) < HIGH_FROM:
            return CRITICAL_SUMMARY
    return _SUMMARIES[level]


def _capped(flags: List[RedFlag]) -> Dict[Category, int]:
    totals = {category: 0 for category in Category}
    for flag in flags:
        totals[flag.category] += flag.points
    return {c: min(points, CATEGORY_CAPS[c]) for c, points in totals.items()}


def score_flags(flags: Iterable[RedFlag]) -> Tuple[int, Dict[Category, int]]:
    """Return the total score and the capped points per category.

    The highest critical floor lifts the total only, so it can exceed the category sum.
    """
    found = list(flags)
    capped = _capped(found)
    floor = max((f.critical_floor for f in found if f.critical_floor is not None), default=0)
    return min(100, max(sum(capped.values()), floor)), capped
