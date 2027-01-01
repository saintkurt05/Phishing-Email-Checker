"""Code written for the first version must keep working."""

from __future__ import annotations

import inspect


def test_old_imports_still_work(samples_dir):
    from phishing_checker import (
        AnalysisReport,
        Category,
        RedFlag,
        RiskLevel,
        Severity,
        analyze_bytes,
        analyze_file,
        defang,
        to_json,
        to_markdown,
    )

    path = samples_dir / "01_gcash_verification.eml"
    report = analyze_file(path)
    assert isinstance(report, AnalysisReport)
    assert report.source == path.name
    assert report.level is RiskLevel.HIGH
    assert report.score == analyze_bytes(path.read_bytes(), "x.eml").score
    assert RedFlag("x", Category.LINKS, Severity.LOW, "t", "e", "w", 1).evidence == []
    assert all(callable(f) for f in (defang, to_json, to_markdown))


def test_new_options_are_keyword_only_and_off_by_default():
    from phishing_checker import analyze_bytes, analyze_file

    for function in (analyze_bytes, analyze_file):
        parameters = inspect.signature(function).parameters
        assert parameters["lang"].kind is inspect.Parameter.KEYWORD_ONLY
        assert parameters["lang"].default == "en"
        assert parameters["redact"].default is False


def test_json_report_keeps_its_old_keys(samples_dir):
    from phishing_checker import analyze_file

    data = analyze_file(samples_dir / "04_parcel_delivery.eml").to_dict()
    assert {"source", "risk", "category_scores", "email", "flags", "links"} <= set(data)
    assert {
        "id", "category", "severity", "title", "explanation", "why_it_matters", "points",
        "evidence",
    } <= set(data["flags"][0])  # fmt: skip
    assert {"url", "text", "domain", "source", "suspicious", "reasons"} <= set(data["links"][0])
    assert {"filename", "content_type", "size", "suspicious"} <= set(data["attachments"][0])
