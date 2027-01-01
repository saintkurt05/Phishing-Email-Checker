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
from .analyzer import analyze_bytes, analyze_file
from .i18n import SUPPORTED_LANGS, category_label, level_label, severity_label
from .models import AnalysisReport, Category, RiskLevel, Severity
from .report import to_markdown
from .textutil import clip, defang
from .ui_strings import file_type_label, text

_LEVEL_COLOR = {RiskLevel.LOW: "green", RiskLevel.MEDIUM: "yellow", RiskLevel.HIGH: "red"}
_SEVERITY_COLOR = {Severity.LOW: "cyan", Severity.MEDIUM: "yellow", Severity.HIGH: "red"}
_LEVEL_ORDER = [RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishing-checker",
        description="Check saved emails for phishing red flags. Links are never opened.",
    )
    parser.add_argument(
        "files",
        nargs="+",
        metavar="FILE",
        help="one or more .eml files, or Outlook .msg files if the msg extra is installed; "
        "'-' reads one raw email from standard input",
    )
    parser.add_argument("--json", metavar="PATH", help="save a JSON report ('-' prints it)")
    parser.add_argument("--markdown", metavar="PATH", help="save a Markdown report ('-' prints it)")
    parser.add_argument(
        "--lang",
        choices=SUPPORTED_LANGS,
        default="en",
        help="language of the report: en (English, default) or tl (Filipino, Taglish)",
    )
    parser.add_argument(
        "--redact",
        action="store_true",
        help="hide email addresses, names, phone numbers and long numbers in every report. "
        "Best effort: it can miss some, so read the report before you share it",
    )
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
    if args.files.count("-") > 1:
        parser.error("'-' (standard input) can be used only once")
    lang = args.lang
    inputs = {Path(name).resolve() for name in args.files if name != "-"}
    for target in (args.json, args.markdown):
        if target and target != "-" and Path(target).resolve() in inputs:
            parser.error("a report cannot overwrite one of the emails being checked")

    errors = Console(stderr=True)
    failed = False
    reports: List[AnalysisReport] = []
    for name in args.files:
        try:
            if name == "-":
                data = _read_stdin(errors, lang)
                reports.append(analyze_bytes(data, "stdin", lang=lang, redact=args.redact))
            else:
                reports.append(analyze_file(name, lang=lang, redact=args.redact))
        except (OSError, ValueError) as exc:
            reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
            shown = "stdin" if name == "-" else name
            message = text("could_not_read", lang, name=shown, reason=reason)
            # No wrapping: the reason can be a command to copy.
            errors.print(Text(message, style="red"), soft_wrap=True)
            failed = True

    if "-" not in (args.json, args.markdown):
        console = Console()
        for report in reports:
            print_report(report, console)

    if reports:
        if args.json:
            results = [r.to_dict() for r in reports]
            content = json.dumps(
                results[0] if len(args.files) == 1 else results, indent=2, ensure_ascii=False
            )
            failed |= not _write(args.json, content + "\n", errors, lang)
        if args.markdown:
            content = "\n".join(to_markdown(r) for r in reports)
            failed |= not _write(args.markdown, content, errors, lang)

    if failed:
        return 2
    if args.fail_on:
        limit = _LEVEL_ORDER.index(RiskLevel(args.fail_on.capitalize()))
        if any(_LEVEL_ORDER.index(r.level) >= limit for r in reports):
            return 1
    return 0


def _read_stdin(errors: Console, lang: str) -> bytes:
    if sys.stdin.isatty():
        errors.print(Text(text("stdin_waiting", lang)))
    data = sys.stdin.buffer.read()  # bytes, because an email can mix several encodings
    if not data.strip():
        raise ValueError(text("stdin_empty", lang))
    return data


def _write(target: str, content: str, errors: Console, lang: str) -> bool:
    if target == "-":
        sys.stdout.write(content)
        return True
    try:
        Path(target).write_text(content, encoding="utf-8")
    except OSError as exc:
        errors.print(
            Text(
                text("could_not_write", lang, name=target, reason=exc.strerror or exc), style="red"
            )
        )
        return False
    errors.print(Text(text("saved_to", lang, name=target)))
    return True


# Email content is always wrapped in Text, so rich never treats it as formatting.


def print_report(report: AnalysisReport, console: Console) -> None:
    lang = report.lang
    color = _LEVEL_COLOR[report.level]
    filled = round(report.score / 100 * 30)
    risk = text("risk", lang, level=level_label(report.level, lang)).upper()
    meter = Text.assemble(
        (f"{risk}  ", f"bold {color}"),
        ("█" * filled, color),
        ("░" * (30 - filled), "dim"),
        (f"  {report.score}/100", f"bold {color}"),
    )
    details = Table.grid(padding=(0, 2))
    details.add_column(style="dim", no_wrap=True)
    details.add_column(overflow="fold")
    auth, missing = report.email.auth, text("not_reported", lang)
    for label, value in (
        (text("subject", lang), report.email.subject),
        (text("from", lang), report.email.headers.get("From", "")),
        (text("reply_to", lang), report.email.headers.get("Reply-To", "")),
        (
            text("checks", lang),
            f"SPF {auth.spf or missing}, DKIM {auth.dkim or missing}, "
            f"DMARC {auth.dmarc or missing}",
        ),
    ):
        if value:
            details.add_row(label, Text(clip(value, 200)))
    parts = [meter, Text(), Text(report.summary)]
    for flag in report.critical_flags:
        warning = f"! {text('critical_warning', lang).upper()}: {flag.title}"
        parts += [Text(), Text(warning, style="bold red")]
    if report.redacted:
        parts += [Text(), Text(text("redacted_note", lang), style="italic")]
    console.print()
    console.print(
        Panel(
            Group(*parts, Text(), details),
            title=Text(clip(report.source, 80)),
            border_style=color,
        )
    )
    for category in Category:
        flags = report.flags_in(category)
        if not flags:
            continue
        points = report.category_scores[category]
        console.print(Text(f"\n{category_label(category, lang)} (+{points})", style="bold"))
        for flag in flags:
            severity = severity_label(flag.severity, lang).upper()
            badge = (f"[{severity}]", f"bold {_SEVERITY_COLOR[flag.severity]}")
            if flag.critical:
                badge = (f"[{text('critical', lang).upper()}]", "bold white on red")
            console.print(Text.assemble("  ", badge, " ", (flag.title, "bold")))
            if flag.critical:
                _indented(console, Text(text("critical_note", lang), style="bold red"))
            _indented(console, Text(flag.explanation))
            why = f"{text('why_it_matters', lang)}: "
            _indented(console, Text.assemble((why, "italic"), flag.why_it_matters))
            for item in flag.evidence:
                _indented(console, Text(f"> {item}", style="dim"))
    if not report.flags:
        console.print(Text(f"\n{text('no_flags', lang)}.", style="green"))
    _print_links(report, console)
    _print_attachments(report, console)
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
    lang = report.lang
    table = Table(title=text("links_table", lang), title_justify="left")
    table.add_column(text("link", lang), overflow="fold", ratio=1)
    table.add_column(text("result", lang), overflow="fold", ratio=1)
    for link in report.email.links:
        address = clip(defang(link.url), 120)
        if link.source == "qr":
            address += f"\n{text('qr_found_in', lang)}: {clip(link.found_in, 80)}"
        table.add_row(Text(address), _result(link.reasons, text("nothing_suspicious", lang)))
    console.print()
    console.print(table)


def _print_attachments(report: AnalysisReport, console: Console) -> None:
    if not report.email.attachments:
        return
    lang = report.lang
    table = Table(title=text("attachments", lang), title_justify="left")
    table.add_column(text("file", lang), overflow="fold", ratio=1)
    table.add_column(text("result", lang), overflow="fold", ratio=1)
    for item in report.email.attachments:
        name = clip(item.filename, 120)
        real_type = file_type_label(item.detected_type, lang)
        if real_type:
            name += f"\n{text('real_type', lang)}: {real_type}"
        table.add_row(Text(name), _result(item.reasons, text("nothing_risky", lang)))
    console.print()
    console.print(table)


def _result(reasons: List[str], all_clear: str) -> Text:
    return Text("; ".join(reasons) or all_clear, style="red" if reasons else "green")
