from __future__ import annotations

from typing import Optional

import pytest

from phishing_checker import Category, RedFlag, RiskLevel, Severity
from phishing_checker.models import CRITICAL_FLOOR
from phishing_checker.scoring import (
    CATEGORY_CAPS,
    CRITICAL_SUMMARY,
    level_for,
    score_flags,
    summary_for,
)


def _flag(category: Category, points: int, floor: Optional[int] = None) -> RedFlag:
    return RedFlag(
        "sample", category, Severity.HIGH, "title", "found", "why", points, critical_floor=floor
    )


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


@pytest.mark.parametrize("category", list(Category))
def test_one_critical_flag_alone_is_high(category):
    flag = _flag(category, 5, CRITICAL_FLOOR)
    total, by_category = score_flags([flag])
    assert flag.critical
    assert total == CRITICAL_FLOOR
    assert level_for(total) is RiskLevel.HIGH
    assert by_category[category] == 5  # the floor lifts the total only


def test_floor_never_lowers_or_adds_to_a_higher_score():
    others = [_flag(c, 30) for c in Category]
    assert score_flags(others)[0] == score_flags([*others, _flag(Category.LINKS, 0, 60)])[0]


def test_highest_floor_wins():
    flags = [_flag(Category.LINKS, 1, 60), _flag(Category.CONTENT, 1, 75)]
    assert score_flags(flags)[0] == 75
    assert score_flags([_flag(Category.LINKS, 1, 500)])[0] == 100


def test_summary_says_when_one_sign_decided_the_result():
    critical = _flag(Category.ATTACHMENTS, 10, CRITICAL_FLOOR)
    assert summary_for(RiskLevel.HIGH, [critical]) == CRITICAL_SUMMARY
    several = [critical, *(_flag(c, 40) for c in Category)]
    assert summary_for(RiskLevel.HIGH, several) != CRITICAL_SUMMARY
    assert summary_for(RiskLevel.LOW, []) != CRITICAL_SUMMARY


def test_critical_attachment_makes_an_otherwise_clean_email_high(analyze):
    report = analyze(attachments=[("invoice.pdf.exe", b"harmless test text")])
    assert report.level is RiskLevel.HIGH
    assert report.critical_flags
    assert report.summary == CRITICAL_SUMMARY
    assert report.to_dict()["flags"][0]["critical"] is True


def test_ordinary_attachment_warning_does_not_reach_high(analyze):
    report = analyze(attachments=[("files.zip", b"harmless test text")])
    assert report.flags
    assert not report.critical_flags
    assert report.level is not RiskLevel.HIGH
