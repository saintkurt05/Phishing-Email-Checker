"""Every warning must read well in Filipino too, and translation must not change results."""

from __future__ import annotations

import ast
import copy
import re
from pathlib import Path
from typing import Set

import pytest

import phishing_checker
from phishing_checker import Category, RedFlag, RiskLevel, Severity, analyze_bytes
from phishing_checker.i18n import (
    SUPPORTED_LANGS,
    advice_for,
    category_label,
    level_label,
    localize_flag,
    localize_report,
    severity_label,
)
from phishing_checker.ui_strings import STRINGS

DETECTORS = Path(phishing_checker.__file__).parent / "detectors"
SAMPLES = Path(__file__).resolve().parent.parent / "samples"
CORPUS = Path(__file__).resolve().parent / "corpus"
MAILS = sorted([*SAMPLES.glob("*.eml"), *CORPUS.glob("*.eml")])
PARAMS = {
    "brand": "GCash",
    "name": "GCash Support",
    "domain": "a.invalid",
    "shown": "b@example.com",
    "address": "c@a.invalid",
    "sender_domain": "d.invalid",
    "ip": "192.0.2.9",
    "claimed": "e.invalid",
    "actual": "f.invalid",
    "signer": "g.invalid",
}
PLACEHOLDER = re.compile(r"\{\w*\}")


def flag_ids_in_source() -> Set[str]:
    """Every id a detector can emit, read from the code, so that a new one cannot be missed."""
    found: Set[str] = set()
    for path in DETECTORS.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and getattr(node.func, "id", "") in (
                "RedFlag", "_flag", "_Rule",
            ):  # fmt: skip
                first = node.args[0] if node.args else None
                if isinstance(first, ast.Constant) and isinstance(first.value, str):
                    found.add(first.value)
            # Tables such as _RULES = {"ip_url": _Rule(...)} or {"html_smuggling": (...)}
            if isinstance(node, ast.AnnAssign) and getattr(node.target, "id", "") == "_RULES":
                if isinstance(node.value, ast.Dict):
                    keys = [k.value for k in node.value.keys if isinstance(k, ast.Constant)]
                    found.update(str(key) for key in keys)
    return found


FLAG_IDS = sorted(flag_ids_in_source())


def test_the_source_scan_finds_the_flags():
    assert len(FLAG_IDS) >= 40
    assert {
        "dkim_misaligned", "auth_headers_conflict", "brand_from_free_mail", "received_time_gap",
        "disguised_program", "file_type_mismatch", "html_smuggling", "abused_hosting",
        "qr_code_link", "credential_form", "spf_fail", "ip_url", "missing_sender",
    } <= set(FLAG_IDS)  # fmt: skip
    for path in MAILS:
        for flag in analyze_bytes(path.read_bytes()).flags:
            assert flag.id in FLAG_IDS


@pytest.mark.parametrize("flag_id", FLAG_IDS)
def test_every_flag_has_a_complete_translation(flag_id):
    english = RedFlag(
        flag_id, Category.LINKS, Severity.LOW, "TITLE", "FOUND", "WHY", 1, ["proof"], params=PARAMS
    )
    filipino = localize_flag(english, "tl")
    for before, after in (
        (english.title, filipino.title),
        (english.explanation, filipino.explanation),
        (english.why_it_matters, filipino.why_it_matters),
    ):
        assert after
        assert after != before
        assert not PLACEHOLDER.search(after)
    assert filipino.evidence == ["proof"]
    assert localize_flag(english, "en") == english


@pytest.mark.parametrize("path", MAILS, ids=lambda p: p.name)
def test_real_reports_are_fully_translated(path):
    english = analyze_bytes(path.read_bytes())
    filipino = analyze_bytes(path.read_bytes(), lang="tl")
    assert (filipino.lang, filipino.score, filipino.level) == ("tl", english.score, english.level)
    assert filipino.summary != english.summary
    assert [f.id for f in filipino.flags] == [f.id for f in english.flags]
    for before, after in zip(english.flags, filipino.flags):
        assert after.title != before.title
        assert after.explanation != before.explanation
        assert after.why_it_matters != before.why_it_matters
        assert after.evidence == before.evidence
    items = [*zip(english.email.links, filipino.email.links)]
    items += [*zip(english.email.attachments, filipino.email.attachments)]
    for before, after in items:
        assert len(after.reasons) == len(after.reason_ids) == len(before.reasons)
        assert not set(before.reasons) & set(after.reasons)


def test_translation_does_not_change_the_original(samples_dir):
    report = analyze_bytes((samples_dir / "04_parcel_delivery.eml").read_bytes())
    before = copy.deepcopy(report)
    localize_report(report, "tl")
    assert report == before


def test_braces_in_the_email_are_not_placeholders(analyze):
    report = analyze(from_='"GCash {brand} {0}" <a@x.invalid>')
    spoof = next(f for f in report.flags if f.id == "display_name_spoof")
    assert "{brand} {0}" in localize_flag(spoof, "tl").explanation


def test_labels_and_advice_in_both_languages():
    assert SUPPORTED_LANGS == ("en", "tl")
    for level in RiskLevel:
        assert level_label(level) == level.value
        assert level_label(level, "tl") != level.value
        assert len(advice_for(level, "tl")) == len(advice_for(level)) >= 3
        assert not set(advice_for(level, "tl")) & set(advice_for(level))
    for category in Category:
        assert category_label(category) == category.label
        assert category_label(category, "tl")
    assert len({severity_label(s, "tl") for s in Severity}) == len(Severity)


def test_unknown_language_falls_back_to_english(build_eml):
    data = build_eml(reply_to="<x@elsewhere.invalid>")
    assert analyze_bytes(data, lang="xx").summary == analyze_bytes(data).summary


def test_page_texts_match_in_both_languages():
    english, filipino = STRINGS["en"], STRINGS["tl"]
    assert set(english) == set(filipino)
    for key, text in english.items():
        assert filipino[key].strip(), key
        assert sorted(PLACEHOLDER.findall(text)) == sorted(PLACEHOLDER.findall(filipino[key])), key
