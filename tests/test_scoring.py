from __future__ import annotations

import pytest

from phishing_checker import Category, RedFlag, RiskLevel, Severity
from phishing_checker.scoring import CATEGORY_CAPS, level_for, score_flags


def _flag(category: Category, points: int) -> RedFlag:
    return RedFlag("sample", category, Severity.HIGH, "title", "found", "why", points)


@pytest.mark.parametrize(
    "score, level",
    [
        (0, RiskLevel.LOW),
        (24, RiskLevel.LOW),
        (25, RiskLevel.MEDIUM),
        (59, RiskLevel.MEDIUM),
        (60, RiskLevel.HIGH),
        (100, RiskLevel.HIGH),
    ],
)
def test_level_thresholds(score, level):
    assert level_for(score) is level


def test_no_flags_scores_zero():
    total, by_category = score_flags([])
    assert total == 0
    assert by_category == {category: 0 for category in Category}


def test_points_add_up():
    total, by_category = score_flags(
        [_flag(Category.LINKS, 5), _flag(Category.LINKS, 6), _flag(Category.CONTENT, 7)]
    )
    assert total == 18
    assert by_category[Category.LINKS] == 11


@pytest.mark.parametrize("category", list(Category))
def test_each_category_is_capped_below_high(category):
    total, by_category = score_flags([_flag(category, 500)])
    assert total == by_category[category] == CATEGORY_CAPS[category]
    assert level_for(total) is not RiskLevel.HIGH


def test_total_is_capped_at_100():
    assert score_flags([_flag(category, 500) for category in Category])[0] == 100


def test_clean_email_scores_zero(analyze):
    report = analyze()
    assert report.score == 0
    assert report.level is RiskLevel.LOW
    assert report.flags == []


def test_more_problems_raise_the_score(analyze):
    one = analyze(text="See http://192.0.2.1/x")
    two = analyze(text="Enter your OTP at http://192.0.2.1/x", reply_to="<x@other.invalid>")
    assert 0 < one.score < two.score


def test_most_serious_flags_come_first(analyze):
    rank = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2}
    report = analyze(
        text="Dear Customer,\nEnter your OTP at http://192.0.2.1/x",
        attachments=[("a.exe", b"harmless test text")],
    )
    order = [rank[flag.severity] for flag in report.flags]
    assert len(set(order)) > 1
    assert order == sorted(order)
