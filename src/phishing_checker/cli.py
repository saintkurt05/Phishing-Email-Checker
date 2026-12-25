"""Command line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional, Sequence

from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __version__
from .analyzer import analyze_file
from .models import AnalysisReport, Category, RiskLevel, Severity
from .report import to_markdown
from .textutil import clip, defang

_LEVEL_COLOR = {RiskLevel.LOW: "green", RiskLevel.MEDIUM: "yellow", RiskLevel.HIGH: "red"}
_SEVERITY_COLOR = {Severity.LOW: "cyan", Severity.MEDIUM: "yellow", Severity.HIGH: "red"}
_LEVEL_ORDER = [RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishing-checker",
        description="Check .eml files for phishing red flags. Links are never opened.",
    )
    parser.add_argument("files", nargs="+", metavar="FILE", help="one or more .eml files")
    parser.add_argument("--json", metavar="PATH", help="save a JSON report ('-' prints it)")
    parser.add_argument("--markdown", metavar="PATH", help="save a Markdown report ('-' prints it)")
    parser.add_argument(
        "--fail-on",
        choices=["low", "medium", "high"],
        help="exit with code 1 if any email reaches this risk level",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.json == "-" and args.markdown == "-":
        parser.error("only one of --json and --markdown can print to the screen")
    inputs = {Path(name).resolve() for name in args.files}
    for target in (args.json, args.markdown):
        if target and target != "-" and Path(target).resolve() in inputs:
            parser.error("a report cannot overwrite one of the emails being checked")

    errors = Console(stderr=True)
    failed = False
    reports: List[AnalysisReport] = []
    for name in args.files:
        try:
            reports.append(analyze_file(name))
        except (OSError, ValueError) as exc:
            reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
            errors.print(Text(f"Could not read {name}: {reason}", style="red"))
            failed = True

    if "-" not in (args.json, args.markdown):
        console = Console()
        for report in reports:
            print_report(report, console)

    if reports:
        if args.json:
            data = [r.to_dict() for r in reports]
            content = json.dumps(
                data[0] if len(args.files) == 1 else data, indent=2, ensure_ascii=False
            )
            failed |= not _write(args.json, content + "\n", errors)
        if args.markdown:
            content = "\n".join(to_markdown(r) for r in reports)
            failed |= not _write(args.markdown, content, errors)

    if failed:
        return 2
    if args.fail_on:
        limit = _LEVEL_ORDER.index(RiskLevel(args.fail_on.capitalize()))
        if any(_LEVEL_ORDER.index(r.level) >= limit for r in reports):
            return 1
    return 0


def _write(target: str, content: str, errors: Console) -> bool:
    if target == "-":
        sys.stdout.write(content)
        return True
    try:
        Path(target).write_text(content, encoding="utf-8")
    except OSError as exc:
        errors.print(Text(f"Could not write {target}: {exc.strerror or exc}", style="red"))
        return False
    errors.print(Text(f"Report saved to {target}"))
    return True


# Email content is always wrapped in Text, so rich never treats it as formatting.


def print_report(report: AnalysisReport, console: Console) -> None:
    color = _LEVEL_COLOR[report.level]
    filled = round(report.score / 100 * 30)
    meter = Text.assemble(
        (f"{report.level.value.upper()} RISK  ", f"bold {color}"),
        ("█" * filled, color),
        ("░" * (30 - filled), "dim"),
        (f"  {report.score}/100", f"bold {color}"),
    )
    details = Table.grid(padding=(0, 2))
    details.add_column(style="dim", no_wrap=True)
    details.add_column(overflow="fold")
    auth = report.email.auth
    for label, value in (
        ("Subject", report.email.subject),
        ("From", report.email.headers.get("From", "")),
        ("Reply-To", report.email.headers.get("Reply-To", "")),
        (
            "Checks",
            f"SPF {auth.spf or 'not reported'}, DKIM {auth.dkim or 'not reported'}, "
            f"DMARC {auth.dmarc or 'not reported'}",
        ),
    ):
        if value:
            details.add_row(label, Text(clip(value, 200)))
    console.print()
    console.print(
        Panel(
            Group(meter, Text(), Text(report.summary), Text(), details),
            title=Text(clip(report.source, 80)),
            border_style=color,
        )
    )
    for category in Category:
        flags = report.flags_in(category)
        if not flags:
            continue
        points = report.category_scores[category]
        console.print(Text(f"\n{category.label} (+{points})", style="bold"))
        for flag in flags:
            console.print(
                Text.assemble(
                    "  ",
                    (f"[{flag.severity.value.upper()}]", f"bold {_SEVERITY_COLOR[flag.severity]}"),
                    " ",
                    (flag.title, "bold"),
                )
            )
            _indented(console, Text(flag.explanation))
            _indented(console, Text.assemble(("Why it matters: ", "italic"), flag.why_it_matters))
            for item in flag.evidence:
                _indented(console, Text(f"> {item}", style="dim"))
    if not report.flags:
        console.print(Text("\nNo red flags found.", style="green"))
    _print_links(report, console)
    console.print()


def _indented(console: Console, text: Text) -> None:
    grid = Table.grid()
    grid.add_column(width=4)
    grid.add_column(overflow="fold")
    grid.add_row("", text)
    console.print(grid)


def _print_links(report: AnalysisReport, console: Console) -> None:
    if not report.email.links:
        return
    table = Table(title="Links found (altered so they cannot be clicked)", title_justify="left")
    table.add_column("Link", overflow="fold", ratio=1)
    table.add_column("Result", overflow="fold", ratio=1)
    for link in report.email.links:
        reasons = "; ".join(link.reasons)
        table.add_row(
            Text(clip(defang(link.url), 120)),
            Text(reasons or "Nothing suspicious found", style="red" if reasons else "green"),
        )
    console.print()
    console.print(table)
