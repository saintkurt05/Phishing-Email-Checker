"""Measure the checker against the labelled, made-up emails in tests/corpus and samples.

    python scripts/benchmark.py              readable summary
    python scripts/benchmark.py --markdown   tables for the README
    python scripts/benchmark.py --json       everything, for other programs

An email counts as "flagged" when its level is Medium or High. Nothing here goes online.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parent.parent
if importlib.util.find_spec("phishing_checker") is None:
    sys.path.insert(0, str(ROOT / "src"))

import phishing_checker  # noqa: E402
from phishing_checker import analyze_bytes  # noqa: E402

CORPUS_DIR = ROOT / "tests" / "corpus"
SAMPLES_DIR = ROOT / "samples"
FLAGGED_LEVELS = ("Medium", "High")
PHISHING, BENIGN = "phishing", "benign"
KIND = {PHISHING: "Phishing", BENIGN: "Normal"}


@dataclass
class Case:
    file: str
    label: str
    category: str
    title: str
    data: bytes


@dataclass
class Result:
    case: Case
    level: str
    score: int

    @property
    def flagged(self) -> bool:
        return self.level in FLAGGED_LEVELS

    @property
    def correct(self) -> bool:
        return self.flagged == (self.case.label == PHISHING)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file": self.case.file,
            "label": self.case.label,
            "category": self.case.category,
            "title": self.case.title,
            "level": self.level,
            "score": self.score,
            "correct": self.correct,
        }


@dataclass
class Metrics:
    tp: int = 0
    fn: int = 0
    fp: int = 0
    tn: int = 0
    phishing_high: int = 0
    benign_high: int = 0

    @property
    def phishing(self) -> int:
        return self.tp + self.fn

    @property
    def benign(self) -> int:
        return self.fp + self.tn

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 0.0

    @property
    def recall(self) -> float:
        return self.tp / self.phishing if self.phishing else 0.0

    @property
    def f1(self) -> float:
        total = self.precision + self.recall
        return 2 * self.precision * self.recall / total if total else 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tp": self.tp,
            "fn": self.fn,
            "fp": self.fp,
            "tn": self.tn,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "phishing_high": self.phishing_high,
            "benign_high": self.benign_high,
        }


def load_cases() -> List[Case]:
    cases = []
    for entry in json.loads((CORPUS_DIR / "manifest.json").read_text(encoding="utf-8")):
        data = (CORPUS_DIR / entry["file"]).read_bytes()
        cases.append(Case(entry["file"], entry["label"], entry["category"], entry["title"], data))
    for entry in json.loads((SAMPLES_DIR / "manifest.json").read_text(encoding="utf-8")):
        label = BENIGN if entry["expected_level"] == "Low" else PHISHING
        data = (SAMPLES_DIR / entry["file"]).read_bytes()
        cases.append(Case(entry["file"], label, "showcase sample", entry["title"], data))
    return cases


def evaluate(cases: Iterable[Case]) -> List[Result]:
    results = []
    for case in cases:
        # The same source name for all, so a file name can never influence the result.
        report = analyze_bytes(case.data, source="mail.eml")
        results.append(Result(case, report.level.value, report.score))
    return results


def measure(results: Iterable[Result]) -> Metrics:
    metrics = Metrics()
    for result in results:
        high = result.level == "High"
        if result.case.label == PHISHING:
            metrics.tp += result.flagged
            metrics.fn += not result.flagged
            metrics.phishing_high += high
        else:
            metrics.fp += result.flagged
            metrics.tn += not result.flagged
            metrics.benign_high += high
    return metrics


def without_invalid(cases: Iterable[Case]) -> List[Case]:
    """The same emails with .invalid changed to .example, in memory only.

    The checker scores .invalid as a suspicious ending, and only the scam emails use it, so the
    plain result flatters the checker. The .example ending is just as safe and scores nothing.
    Addresses inside QR pictures are not changed.
    """
    return [replace(c, data=re.sub(rb"\.invalid\b", b".example", c.data)) for c in cases]


def by_category(results: Iterable[Result]) -> List[Tuple[str, str, int, int, int]]:
    """(label, category, emails, correct, High), phishing first."""
    groups: Dict[Tuple[str, str], List[Result]] = {}
    for result in results:
        groups.setdefault((result.case.label, result.case.category), []).append(result)
    rows = [
        (label, name, len(g), sum(r.correct for r in g), sum(r.level == "High" for r in g))
        for (label, name), g in groups.items()
    ]
    return sorted(rows, key=lambda row: (row[0] != PHISHING, row[1]))


def qr_note() -> Optional[str]:
    """A plain sentence when QR codes cannot be read, else None."""
    try:
        from phishing_checker.parser import qr_support_available
    except ImportError:
        return "This version of the checker cannot read QR codes."
    if qr_support_available():
        return None
    return (
        "QR support is missing, so links inside QR pictures were not seen. "
        'Install it with: pip install -e ".[qr]"'
    )


def percent(value: float) -> str:
    return f"{value * 100:.1f}%"


def rates(metrics: Metrics) -> str:
    return (
        f"Precision {percent(metrics.precision)}   Recall {percent(metrics.recall)}   "
        f"F1 {percent(metrics.f1)}"
    )


def text_report(results: List[Result], swapped: Metrics) -> str:
    metrics = measure(results)
    lines = [
        f"Checker: {Path(phishing_checker.__file__).parent}",
        f"Emails:  {len(results)} ({metrics.phishing} phishing, {metrics.benign} normal), "
        "all made up",
        "Rule:    Medium or High counts as flagged",
        "",
        f"TP {metrics.tp}   FN {metrics.fn}   FP {metrics.fp}   TN {metrics.tn}",
        rates(metrics),
        f"Phishing rated High: {metrics.phishing_high} of {metrics.phishing}",
        f"Normal rated High:   {metrics.benign_high} of {metrics.benign}",
        "",
        "Without help from the reserved .invalid ending:",
        f"TP {swapped.tp}   FN {swapped.fn}   FP {swapped.fp}   TN {swapped.tn}",
        rates(swapped),
        f"Phishing rated High: {swapped.phishing_high} of {swapped.phishing}",
        "",
        f"{'Kind':<9} {'Category':<26} {'Emails':>6} {'Correct':>8} {'High':>5}",
    ]
    for label, name, count, correct, high in by_category(results):
        lines.append(f"{KIND[label]:<9} {name:<26} {count:>6} {correct:>8} {high:>5}")
    lines += ["", "Wrong results:"]
    wrong = [r for r in results if not r.correct]
    for result in wrong:
        kind = "missed" if result.case.label == PHISHING else "false alarm"
        lines.append(
            f"  {kind:<11} {result.score:>3} {result.level:<6} "
            f"{result.case.file}  {result.case.title}"
        )
    if not wrong:
        lines.append("  none")
    return "\n".join(lines)


def markdown_report(results: List[Result], swapped: Metrics) -> str:
    metrics = measure(results)
    lines = [
        f"{len(results)} made-up emails: {metrics.phishing} phishing and {metrics.benign} normal. "
        "Medium or High counts as flagged.",
        "",
        "| Measure | Result | Without help from `.invalid` |",
        "| --- | --- | --- |",
    ]
    rows = [
        ("Phishing flagged (TP)", metrics.tp, swapped.tp),
        ("Phishing missed (FN)", metrics.fn, swapped.fn),
        ("Normal email flagged by mistake (FP)", metrics.fp, swapped.fp),
        ("Normal email left alone (TN)", metrics.tn, swapped.tn),
        ("Precision", percent(metrics.precision), percent(swapped.precision)),
        ("Recall", percent(metrics.recall), percent(swapped.recall)),
        ("F1", percent(metrics.f1), percent(swapped.f1)),
        (
            "Phishing rated High",
            f"{metrics.phishing_high} of {metrics.phishing}",
            f"{swapped.phishing_high} of {swapped.phishing}",
        ),
        (
            "Normal email rated High",
            f"{metrics.benign_high} of {metrics.benign}",
            f"{swapped.benign_high} of {swapped.benign}",
        ),
    ]
    lines += [f"| {name} | {plain} | {other} |" for name, plain, other in rows]
    lines += [
        "",
        "<details>",
        "<summary>Results per category, and every wrong result</summary>",
        "",
        "| Kind | Category | Emails | Correct | Rated High |",
        "| --- | --- | --- | --- | --- |",
    ]
    for label, name, count, correct, high in by_category(results):
        lines.append(f"| {KIND[label]} | {name} | {count} | {correct} | {high} |")
    wrong = [r for r in results if not r.correct]
    if wrong:
        lines += ["", "| Wrong result | Email | Score |", "| --- | --- | --- |"]
        for result in wrong:
            kind = "Missed" if result.case.label == PHISHING else "False alarm"
            lines.append(f"| {kind} | {result.case.title} | {result.score} ({result.level}) |")
    else:
        lines += ["", "No wrong results."]
    return "\n".join([*lines, "", "</details>"])


def json_report(results: List[Result], swapped: Metrics, note: Optional[str]) -> str:
    content = {
        "metrics": measure(results).to_dict(),
        "metrics_without_invalid": swapped.to_dict(),
        "qr_note": note,
        "categories": [
            {"label": label, "category": name, "emails": count, "correct": correct, "high": high}
            for label, name, count, correct, high in by_category(results)
        ],
        "emails": [result.to_dict() for result in results],
    }
    return json.dumps(content, indent=2, ensure_ascii=False)


def _share(text: str) -> float:
    value = float(text)
    if not 0 <= value <= 1:
        raise argparse.ArgumentTypeError("use a number from 0 to 1, such as 0.9")
    return value


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Measure the checker on made-up emails.")
    shape = parser.add_mutually_exclusive_group()
    shape.add_argument("--markdown", action="store_true", help="print README tables")
    shape.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--min-precision", type=_share, metavar="0-1", help="fail below this")
    parser.add_argument("--min-recall", type=_share, metavar="0-1", help="fail below this")
    options = parser.parse_args(argv)

    cases = load_cases()
    results = evaluate(cases)
    swapped = measure(evaluate(without_invalid(cases)))
    note = qr_note()
    if options.json:
        print(json_report(results, swapped, note))
    elif options.markdown:
        print(markdown_report(results, swapped))
    else:
        print(text_report(results, swapped))
    if note:
        print(note, file=sys.stderr if options.json or options.markdown else sys.stdout)

    metrics = measure(results)
    failed = False
    for name, value, minimum in (
        ("Precision", metrics.precision, options.min_precision),
        ("Recall", metrics.recall, options.min_recall),
    ):
        if minimum is not None and value < minimum:
            print(f"{name} {percent(value)} is below {percent(minimum)}.", file=sys.stderr)
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
