from __future__ import annotations

import json
import socket

import pytest

from scripts import benchmark


def _result(label: str, level: str) -> benchmark.Result:
    return benchmark.Result(benchmark.Case("a.eml", label, "kind", "Title", b""), level, 1)


def test_medium_and_high_count_as_flagged():
    results = [
        _result("phishing", "High"),
        _result("phishing", "Medium"),
        _result("phishing", "Medium"),
        _result("phishing", "Low"),
        _result("benign", "Medium"),
        _result("benign", "Low"),
    ]
    metrics = benchmark.measure(results)
    assert (metrics.tp, metrics.fn, metrics.fp, metrics.tn) == (3, 1, 1, 1)
    assert metrics.precision == metrics.recall == metrics.f1 == 0.75
    assert (metrics.phishing_high, metrics.benign_high) == (1, 0)


def test_empty_metrics_do_not_divide_by_zero():
    metrics = benchmark.measure([])
    assert metrics.precision == metrics.recall == metrics.f1 == 0


def test_json_covers_every_email_without_network(capsys, monkeypatch):
    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("the benchmark tried to go online")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    assert benchmark.main(["--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    metrics = data["metrics"]
    total = len(benchmark.load_cases())
    assert metrics["tp"] + metrics["fn"] + metrics["fp"] + metrics["tn"] == total
    assert len(data["emails"]) == total == sum(c["emails"] for c in data["categories"])


def test_file_names_are_not_shown_to_the_checker(monkeypatch):
    seen = set()
    real = benchmark.analyze_bytes

    def spy(data: bytes, source: str = ""):
        seen.add(source)
        return real(data, source=source)

    monkeypatch.setattr(benchmark, "analyze_bytes", spy)
    benchmark.evaluate(benchmark.load_cases()[:5])
    assert seen == {"mail.eml"}


def test_text_and_markdown_name_every_wrong_result(capsys):
    wrong = [r for r in benchmark.evaluate(benchmark.load_cases()) if not r.correct]
    for arguments in ([], ["--markdown"]):
        assert benchmark.main(arguments) == 0
        out = capsys.readouterr().out
        assert all(result.case.title in out for result in wrong)
    assert "<details>" in out
    assert "</details>" in out


def test_minimums_set_the_exit_code(capsys, monkeypatch):
    results = [_result("phishing", "High"), _result("phishing", "Low")]
    monkeypatch.setattr(benchmark, "evaluate", lambda cases: results)
    assert benchmark.main(["--min-precision", "1", "--min-recall", "0.5"]) == 0
    assert benchmark.main(["--min-recall", "0.6"]) == 1
    assert "Recall 50.0% is below 60.0%" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        benchmark.main(["--min-recall", "90"])


def test_missing_qr_support_is_said_out_loud(capsys, monkeypatch):
    monkeypatch.setattr("phishing_checker.parser.qr_support_available", lambda: False)
    benchmark.main([])
    assert "QR support is missing" in capsys.readouterr().out
    benchmark.main(["--json"])
    captured = capsys.readouterr()
    assert json.loads(captured.out)["qr_note"]
    assert "QR support is missing" in captured.err


@pytest.mark.skipif(benchmark.qr_note() is not None, reason="needs the qr extra")
def test_readme_shows_the_current_numbers(capsys):
    """After a rule changes, update the README with: python scripts/benchmark.py --markdown"""
    readme = (benchmark.ROOT / "README.md").read_text(encoding="utf-8")
    shown = readme.partition("<!-- benchmark:start -->")[2].partition("<!-- benchmark:end -->")[0]
    benchmark.main(["--markdown"])
    assert shown.strip() == capsys.readouterr().out.strip()
