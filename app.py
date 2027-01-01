"""Streamlit web UI for the Phishing Email Checker. Run with: streamlit run app.py

Email content is hostile input. Everything taken from an email goes through safe_text()
and is shown with st.html, which does not interpret Markdown. The email's own HTML is
never rendered, and links from the email are never clickable.
"""

from __future__ import annotations

import base64
import html
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import streamlit as st
import streamlit.components.v1 as components

ROOT = Path(__file__).resolve().parent
SAMPLES_DIR = ROOT / "samples"
UI_DIR = ROOT / "ui"  # styles.css and the artwork
if str(ROOT / "src") not in sys.path:  # lets a fresh clone run without installing the package
    sys.path.insert(0, str(ROOT / "src"))

from phishing_checker import (
    MissingDependencyError,
    analyze_bytes,
    defang,
    redact_report,
    to_json,
    to_markdown,
)
from phishing_checker.i18n import advice_for, category_label, level_label, severity_label
from phishing_checker.models import (
    CRITICAL_FLOOR,
    AnalysisReport,
    AttachmentInfo,
    Category,
    LinkInfo,
    RedFlag,
    RiskLevel,
    Severity,
)
from phishing_checker.parser import msg_support_available
from phishing_checker.scoring import CATEGORY_CAPS
from phishing_checker.ui_strings import file_type_label, sample_title, text

ACTIVE_KEY = "active_input"  # {"kind": "upload" | "sample", "name": str, "data": bytes}
SCROLL_KEY = "scroll_to"
FEATURED_KEY = "featured_sample"
SEARCH_KEY = "search"
INSPECT_KEY = "inspect"
RISK_KEY = "risk_filter"
EXPORT_KEY = "export"
SECTION_KEY = "section"
LANG_KEY = "lang"
REDACT_KEY = "redact"
UPLOAD_ROUND_KEY = "upload_round"  # changing the uploader's key is how Streamlit empties it
MAX_BODY_CHARS = 20_000
MAX_ITEMS = 100

# Widget values stay the same in every language; only the labels shown are translated.
SECTIONS = ("Headers", "Links", "Authentication", "Attachments", "Message")
ALL_FLAGS, CRITICAL_ONLY = "All flags", "Critical only"
BOTH_FORMATS = "Both formats"
OPTION_LABELS = {
    ALL_FLAGS: "filter_all",
    CRITICAL_ONLY: "filter_high",
    BOTH_FORMATS: "export_both",
    **{section: f"section_{section.lower()}" for section in SECTIONS},
}
# Each language is named in itself, so that the switch can be found from either one.
LANGUAGES = {"en": "English", "tl": "Filipino (Taglish)"}
LABELED_KEYS = (INSPECT_KEY, RISK_KEY, EXPORT_KEY, SECTION_KEY, SEARCH_KEY, REDACT_KEY)

# Original artwork in ui/art, one drawing per sample.
ART = {
    "01_gcash_verification.eml": "phone",
    "02_bank_security_alert.eml": "shield",
    "03_maya_promo.eml": "gift",
    "04_parcel_delivery.eml": "parcel",
    "05_legitimate_newsletter.eml": "letter",
}
DEFAULT_ART = "letter"

AUTH_CHECKS = (("spf", "SPF"), ("dkim", "DKIM"), ("dmarc", "DMARC"))
AUTH_TONES = {"pass": "low", "fail": "high", "softfail": "medium", "none": "neutral"}
DISGUISES = ("disguised_program", "file_type_mismatch", "html_smuggling")


# ---------- Language ----------


def current_lang() -> str:
    return st.session_state.get(LANG_KEY) or "en"


def option_label(value: str) -> str:
    """Label of a widget value. Names such as "JSON" are the same in every language."""
    return text(OPTION_LABELS[value], current_lang()) if value in OPTION_LABELS else value


def on_language() -> None:
    # Streamlit sees a widget with new labels as a new widget and would reset it.
    for key in LABELED_KEYS:
        if key in st.session_state:
            st.session_state[key] = st.session_state[key]


# ---------- Safe text and HTML helpers ----------

# Needs a host after "://", so prose such as "starts with http:// instead" stays readable.
_URL = re.compile(r"(?:https?|ftp)://[^\s<>\"'.,;)][^\s<>\"']*", re.IGNORECASE)
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
# Characters that reorder text on screen, used to disguise names such as "fdp.exe".
_BIDI = re.compile("[\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def safe_text(value: object) -> str:
    """Make untrusted text safe to place in HTML content or a quoted attribute."""
    shown = _CONTROL.sub("", str(value).replace("\r\n", "\n"))
    shown = _BIDI.sub(lambda m: f"[U+{ord(m.group()):04X}]", shown)
    shown = _URL.sub(lambda m: defang(m.group()), shown)
    return html.escape(shown, quote=True)


def icon(name: str) -> str:
    """Decorative only: the words beside it always carry the meaning."""
    return f'<span class="pc-i pc-i-{name}" aria-hidden="true"></span>'


def pill(label: str, tone: str, extra: str = "") -> str:
    return f'<span class="pc-pill pc-{tone} {extra}">{icon(tone)}{safe_text(label)}</span>'


def bullet_list(items: List[str], code: bool = False) -> str:
    template = '<li><span class="pc-code">{}</span></li>' if code else "<li>{}</li>"
    return '<ul class="pc-list">' + "".join(template.format(safe_text(i)) for i in items) + "</ul>"


def table_html(rows: List[Tuple[str, str]]) -> str:
    """Rows are (untrusted label, HTML that is already safe)."""
    cells = "".join(
        f'<tr><th scope="row">{safe_text(label)}</th><td>{value}</td></tr>' for label, value in rows
    )
    return f'<table class="pc-table">{cells}</table>'


def risk_words(report: AnalysisReport) -> str:
    return text("risk", report.lang, level=level_label(report.level, report.lang))


def verdict_html(report: AnalysisReport) -> str:
    lang, score = report.lang, max(0, min(100, report.score))
    tone = report.level.value.lower()
    bands = ((RiskLevel.LOW, 25), (RiskLevel.MEDIUM, 35), (RiskLevel.HIGH, 40))
    track = "".join(
        f'<span class="{f"pc-{tone} pc-on" if level is report.level else ""}" '
        f'style="flex:{width}"></span>'
        for level, width in bands
    )
    labels = "".join(
        f'<span class="{"pc-on" if level is report.level else ""}" style="flex:{width}">'
        f"{safe_text(level_label(level, lang))}</span>"
        for level, width in bands
    )
    about = "".join(
        f"<div><dt>{text(key, lang)}</dt>"
        f"<dd>{safe_text(shorten(value) or text('not_given', lang))}</dd></div>"
        for key, value in (
            ("from", report.email.headers.get("From", "")),
            ("subject", report.email.subject),
        )
    )
    meter = text("meter_label", lang, score=score, level=level_label(report.level, lang))
    return (
        f'<div class="pc-panel pc-verdict pc-verdict-{tone}"><div class="pc-head">'
        f"{pill(risk_words(report), tone, 'pc-badge')}"
        f'<span class="pc-score"><strong>{score}</strong> {text("out_of_100", lang)}</span></div>'
        f'<p class="pc-summary">{safe_text(report.summary)}</p>{critical_html(report)}'
        f'<div class="pc-meter" role="img" aria-label="{safe_text(meter)}">'
        f'{track}<i style="left:{score}%"></i></div>'
        f'<div class="pc-bands" aria-hidden="true">{labels}</div>'
        f'<dl class="pc-about">{about}</dl></div>'
    )


def critical_html(report: AnalysisReport) -> str:
    """The signs that decide the result by themselves, named inside the verdict."""
    flags = report.critical_flags
    if not flags:
        return ""
    return (
        f'<div class="pc-critical-box">{icon("critical")}<div>'
        f"<strong>{text('critical_warning', report.lang)}</strong>"
        f"{bullet_list([flag.title for flag in flags])}</div></div>"
    )


def shorten(value: str, limit: int = 200) -> str:
    return value if len(value) <= limit else value[:limit].rstrip() + "..."


def advice_html(level: RiskLevel, lang: str = "en") -> str:
    steps = "".join(f"<li><span>{safe_text(step)}</span></li>" for step in advice_for(level, lang))
    return (
        f'<div class="pc-panel pc-mint"><h2 class="pc-in">{text("what_to_do", lang)}</h2>'
        f'<ol class="pc-steps">{steps}</ol></div>'
    )


def category_scores_html(report: AnalysisReport) -> str:
    bars = []
    for category in Category:
        points, cap = report.category_scores.get(category, 0), CATEGORY_CAPS[category]
        share = text("x_of_y", report.lang, x=f"<strong>{points}</strong>", y=cap)
        bars.append(
            '<div><div class="pc-bar-text">'
            f"<span>{safe_text(category_label(category, report.lang))}</span>"
            f"<span>{share}</span></div>"
            f'<div class="pc-bar" aria-hidden="true"><i style="width:{100 * points // cap}%"></i>'
            "</div></div>"
        )
    return f'<div class="pc-panel pc-bars">{"".join(bars)}</div>'


def flag_card_html(flag: RedFlag, lang: str = "en") -> str:
    # Green for low severity would read as "all good".
    tone = "info" if flag.severity is Severity.LOW else flag.severity.value
    severity = severity_label(flag.severity, lang).capitalize()
    labels = pill(text("severity", lang, level=severity), tone)
    note = evidence = ""
    if flag.critical:
        labels = pill(text("critical", lang), "critical")
        note = f'<p class="pc-critical-note">{text("critical_note", lang)}</p>'
    if flag.evidence:
        seen = text("what_we_saw", lang)
        evidence = f'<p class="pc-label">{seen}</p>' + bullet_list(flag.evidence, code=True)
    return (
        f'<div class="pc-card{" pc-card-critical" if flag.critical else ""}"><div class="pc-head">'
        f'<span class="pc-title">{safe_text(flag.title)}</span>{labels}</div>'
        f"{note}<p>{safe_text(flag.explanation)}</p>"
        f"<details><summary>{text('why_and_what', lang)}</summary>"
        f"<p>{safe_text(flag.why_it_matters)}</p>{evidence}</details></div>"
    )


def link_html(link: LinkInfo, lang: str = "en") -> str:
    status = (
        pill(text("suspicious", lang), "high")
        if link.suspicious
        else pill(text("no_issue", lang), "neutral")
    )
    origin = ""
    if link.source == "qr":
        status += " " + pill(text("qr_short", lang), "qr")
        origin = (
            f"<p>{text('qr_found_in', lang)}: "
            f'<span class="pc-code">{safe_text(link.found_in)}</span></p>'
        )
    shown = f"<p>{text('text_shown', lang)}: {safe_text(link.text)}</p>" if link.text else ""
    reasons = bullet_list(link.reasons) if link.reasons else ""
    address = html.escape(defang(_CONTROL.sub("", link.url)), quote=True)
    bad = " pc-bad" if link.suspicious else ""
    return (
        f'<div class="pc-card">{status}<p class="pc-first">{text("goes_to", lang)}: '
        f'<span class="pc-code{bad}">{address}</span></p>{origin}{shown}{reasons}</div>'
    )


def attachment_html(item: AttachmentInfo, lang: str = "en") -> str:
    status = (
        pill(text("risky", lang), "high")
        if item.suspicious
        else pill(text("no_issue", lang), "neutral")
    )
    reasons = bullet_list(item.reasons) if item.reasons else ""
    size = text("size_bytes", lang, size=f"{item.size:,}")
    details = f"{item.content_type or text('unknown_type', lang)}, {size}"
    real_type = file_type_label(item.detected_type, lang)
    if real_type:
        disguised = any(reason in DISGUISES for reason in item.reason_ids)
        real_type = (
            f"<p>{text('real_type', lang)}: "
            f'<strong class="{"pc-bad pc-code" if disguised else ""}">{real_type}</strong></p>'
        )
    return (
        f'<div class="pc-card">{status}<p class="pc-first">'
        f'<span class="pc-code">{safe_text(item.filename)}</span></p>'
        f"<p>{safe_text(details)}</p>{real_type}{reasons}</div>"
    )


def auth_html(report: AnalysisReport) -> str:
    rows = []
    for field, name in AUTH_CHECKS:
        verdict: Optional[str] = getattr(report.email.auth, field)
        if verdict is None:
            label, tone = text("auth_missing", report.lang), "neutral"
        elif verdict in AUTH_TONES:
            label, tone = text(f"auth_{verdict}", report.lang), AUTH_TONES[verdict]
        else:
            label, tone = text("auth_unclear", report.lang, verdict=verdict), "medium"
        rows.append((name, f"{pill(label, tone)}<br>{text(f'ask_{field}', report.lang)}"))
    return table_html(rows)


# ---------- Carousel cards ----------


def auth_summary(report: AnalysisReport) -> str:
    """SPF and DKIM in a few words, for example "Fail / None"."""

    def short(verdict: Optional[str]) -> str:
        known = verdict if verdict in AUTH_TONES else "unclear"
        return text(f"auth_short_{'missing' if verdict is None else known}", report.lang)

    return f"{short(report.email.auth.spf)} / {short(report.email.auth.dkim)}"


def risk_pill(report: AnalysisReport) -> str:
    tone = report.level.value.lower()
    return pill(f"{level_label(report.level, report.lang)} {report.score}", tone)


def title_of(sample: Dict[str, Any], lang: str) -> str:
    return sample_title(sample["file"], sample["title"], lang)


def side_card_html(sample: Dict[str, Any], report: AnalysisReport) -> str:
    lang, links, files = report.lang, report.email.links, report.email.attachments
    risky_files = sum(item.suspicious for item in files)
    flagged = text("x_of_y", lang, x=sum(link.suspicious for link in links), y=len(links))
    stats = (
        (text("risk_score", lang), risk_pill(report)),
        ("SPF / DKIM", safe_text(auth_summary(report))),
        (text("flagged_links", lang), flagged),
        (
            text("attachments", lang),
            text("x_risky", lang, x=risky_files) if risky_files else str(len(files)),
        ),
    )
    rows = "".join(f"<div><dt>{label}</dt><dd>{value}</dd></div>" for label, value in stats)
    return (
        f'<div class="pc-side"><div class="pc-art pc-art-{art_for(sample)}"></div>'
        f'<h3 class="pc-name">{safe_text(title_of(sample, lang))}</h3>'
        f'<dl class="pc-stats">{rows}</dl></div>'
    )


def front_card_html(sample: Dict[str, Any], report: AnalysisReport) -> str:
    level = level_label(report.level, report.lang)
    label = text("risk_of_100", report.lang, level=level, score=report.score)
    return (
        f'<div class="pc-front"><div class="pc-art pc-art-{art_for(sample)}"></div>'
        f"{pill(label, report.level.value.lower())}"
        f"<h3>{safe_text(title_of(sample, report.lang))}</h3></div>"
    )


def art_for(sample: Dict[str, Any]) -> str:
    return ART.get(sample["file"], DEFAULT_ART)


def carousel_window(files: List[str], featured: str) -> List[str]:
    """Up to four files in their own order. They stay put, so the featured card moves along them.

    The row slides only when the featured one would fall off its end.
    """
    start = max(0, files.index(featured) - 3)
    return files[start : start + 4]


# ---------- Search ----------


def matches(query: str, *texts: str) -> bool:
    """Case-insensitive, and finds bad[.]site when the visitor types bad.site or the reverse."""
    wanted = query.strip().casefold().replace("[.]", ".")
    return wanted in "\n".join(texts).casefold().replace("[.]", ".")


def sample_matches(query: str, sample: Dict[str, Any], report: AnalysisReport) -> bool:
    return matches(
        query,
        sample["title"],
        title_of(sample, report.lang),
        sample["description"],
        risk_words(report),
        *report.email.headers.values(),
        *(link.domain for link in report.email.links),
        *(flag.title for flag in report.flags),
    )


def visible_flags(report: AnalysisReport, query: str, critical_only: bool) -> List[RedFlag]:
    return [
        flag
        for flag in report.flags
        if (not critical_only or flag.critical or flag.severity is Severity.HIGH)
        and matches(query, flag.title, flag.explanation, *flag.evidence)
    ]


# ---------- Choosing the input: the most recent action wins ----------


def load_samples() -> List[Dict[str, Any]]:
    try:
        samples = json.loads((SAMPLES_DIR / "manifest.json").read_text(encoding="utf-8"))
        return [s for s in samples if (SAMPLES_DIR / s["file"]).is_file()]
    except (OSError, ValueError, KeyError, TypeError):
        return []


def uploader_key() -> str:
    return f"upload_{st.session_state.get(UPLOAD_ROUND_KEY, 0)}"


def reset_uploader() -> None:
    st.session_state[UPLOAD_ROUND_KEY] = st.session_state.get(UPLOAD_ROUND_KEY, 0) + 1


def open_email(kind: str, name: str, data: bytes) -> None:
    st.session_state[ACTIVE_KEY] = {"kind": kind, "name": name, "data": data}
    # A new report always starts unfiltered by search, so no warning is hidden by accident.
    st.session_state[SEARCH_KEY] = ""
    st.session_state[SCROLL_KEY] = "report"


def on_upload() -> None:
    uploaded = st.session_state.get(uploader_key())
    if uploaded is None:  # the visitor removed the file
        st.session_state.pop(ACTIVE_KEY, None)
        return
    st.session_state[RISK_KEY] = ALL_FLAGS
    open_email("upload", uploaded.name, uploaded.getvalue())


def on_analyze(name: str) -> None:
    open_email("sample", name, (SAMPLES_DIR / name).read_bytes())
    on_inspect()
    reset_uploader()


def on_feature(name: str) -> None:
    st.session_state[FEATURED_KEY] = name


def on_inspect() -> None:
    st.session_state[SECTION_KEY] = st.session_state.get(INSPECT_KEY, SECTIONS[0])


def on_show_all() -> None:
    st.session_state[SEARCH_KEY] = ""
    st.session_state[RISK_KEY] = ALL_FLAGS


def on_clear() -> None:
    st.session_state.pop(ACTIVE_KEY, None)
    st.session_state[SCROLL_KEY] = "top"
    reset_uploader()


# ---------- Page sections ----------


@st.cache_data(show_spinner=False)
def page_css(modified: float, lang: str = "en", msg_files: bool = False) -> str:
    """Cached. `modified` reloads the design when a stylesheet or drawing changes."""

    def data_uri(name: str) -> str:
        encoded = base64.b64encode((UI_DIR / "art" / f"{name}.svg").read_bytes()).decode()
        return f'url("data:image/svg+xml;base64,{encoded}")'

    # Streamlit writes the upload box's own words in English, so styles.css replaces them.
    button = text("upload_button_msg" if msg_files else "upload_button", lang)
    words = f'--upload-button:"{button}";--upload-hint:"{text("upload_hint", lang)}"'
    art = "".join(
        f".pc-art-{name}{{background-image:{data_uri(name)}}}" for name in sorted(set(ART.values()))
    )
    css = (UI_DIR / "styles.css").read_text(encoding="utf-8")
    return f"<style>{css}\n:root{{--pattern:{data_uri('pattern')};{words}}}{art}</style>"


@st.cache_resource(show_spinner=False)
def sample_report(name: str, modified: float, lang: str = "en") -> AnalysisReport:
    """Cached so that turning the carousel is instant. `modified` refreshes edited samples."""
    return analyze_bytes((SAMPLES_DIR / name).read_bytes(), source=name, lang=lang)


def report_for(sample: Dict[str, Any]) -> AnalysisReport:
    modified = (SAMPLES_DIR / sample["file"]).stat().st_mtime
    return sample_report(sample["file"], modified, current_lang())


def scroll_once() -> None:
    """Streamlit keeps the old scroll position, which would leave a new report off screen."""
    target = st.session_state.pop(SCROLL_KEY, None)
    if target not in ("top", "report"):
        return
    components.html(  # fixed script; never put email content in here
        "<script>const page = window.parent.document;"
        "const go = (tries) => {"
        f"const spot = page.getElementById('{target}');"
        "if (spot) spot.scrollIntoView({block: 'start'});"
        "else if (tries) setTimeout(() => go(tries - 1), 100);"
        "}; go(20);</script>",
        height=0,
    )


def render_tools(lang: str) -> None:
    with st.container(key="tools"):
        # The name of this control never changes, so switching does not reset it.
        st.radio(
            "Language / Wika",
            tuple(LANGUAGES),
            key=LANG_KEY,
            format_func=LANGUAGES.__getitem__,
            horizontal=True,
            on_change=on_language,
        )
        st.toggle(text("redact_toggle", lang), key=REDACT_KEY, help=text("redact_help", lang))


def render_nav(report: Optional[AnalysisReport], lang: str) -> None:
    with st.container(key="nav"):
        left, middle, right, menu = st.columns([4.6, 3.1, 2, 0.6], vertical_alignment="center")
        left.html(
            f'<div class="pc-nav" id="top"><span class="pc-mark">{icon("shield")}</span>'
            f'<a class="pc-link" href="#top">{text("nav_checker", lang)}</a>'
            f'<a class="pc-link" href="#samples">{text("nav_samples", lang)}</a>'
            f'<a class="pc-link" href="#how">{text("nav_how", lang)}</a></div>'
        )
        middle.text_input(
            text("search_label", lang),
            key=SEARCH_KEY,
            placeholder=text("search_placeholder", lang),
            label_visibility="collapsed",
        )
        count = len(report.flags) if report else 0
        badge = f'<span class="pc-count{" pc-count-on" if count else ""}">{count}</span>'
        label = text("nav_report", lang)
        if report:
            right.html(f'<a class="pc-link pc-flagged" href="#report">{badge}{label}</a>')
        else:
            right.html(f'<span class="pc-flagged pc-muted">{badge}{label}</span>')
        with menu.popover(text("menu", lang), icon=":material/menu:"):
            render_menu(report is not None, lang)


def render_menu(has_report: bool, lang: str) -> None:
    st.markdown(f"**{text('menu_title', lang)}**")
    st.markdown(text("menu_steps", lang))
    if msg_support_available():
        st.markdown(text("menu_msg", lang))
    st.caption(text("menu_safe", lang))
    if has_report:
        st.button(text("close_the_report", lang), key="plain_clear", on_click=on_clear)


def render_hero(lang: str) -> None:
    with st.container(key="hero"):
        left, right = st.columns([1, 1.7])
        with left:
            st.html(
                f'<div class="pc-tag"><strong>{text("tag_title", lang)}</strong>'
                f"<span>{text('tag_drop', lang)}</span></div>"
            )
            st.file_uploader(
                # Same words in every language: a new label would drop the chosen file.
                "Upload a saved email / Mag-upload ng na-save na email",
                type=["eml", "msg"] if msg_support_available() else ["eml"],
                key=uploader_key(),
                on_change=on_upload,
                label_visibility="collapsed",
            )
            st.html(
                f'<p class="pc-notice">{icon("medium")}<span>'
                f"<strong>{text('upload_warning', lang)}</strong> "
                f"{text('upload_server', lang)}</span></p>"
            )
        right.html(
            f'<div class="pc-hero"><h1>{text("hero_title_1", lang)} <br>'
            f"{text('hero_title_2', lang)}</h1><p>{text('hero_text', lang)}</p>"
            f'<a class="pc-link pc-cta" href="#samples">{text("hero_try", lang)}</a></div>'
        )


def render_carousel(query: str, lang: str) -> None:
    st.html('<div id="samples"></div>')
    samples = {s["file"]: s for s in load_samples()}
    found = [name for name, s in samples.items() if sample_matches(query, s, report_for(s))]
    if not found:
        if samples:
            st.write(text("no_sample_match", lang))
            st.button(text("show_all_samples", lang), key="plain_samples", on_click=on_show_all)
        return
    featured = st.session_state.get(FEATURED_KEY)
    if featured not in found:
        featured = found[min(1, len(found) - 1)]
    names = carousel_window(found, featured)
    with st.container(key="carousel"):
        widths = [1.45 if name == featured else 1.0 for name in names] + [1.0] * (4 - len(names))
        for column, name in zip(st.columns(widths), names):
            with column:
                if name == featured:
                    render_featured(samples[name], found, lang)
                else:
                    render_side(samples[name], lang)


def render_side(sample: Dict[str, Any], lang: str) -> None:
    name = sample["file"]
    slug = Path(name).stem
    label = text("show_sample", lang, title=title_of(sample, lang))
    with st.container(key=f"side_{slug}"):
        st.html(side_card_html(sample, report_for(sample)))
        st.button(label, key=f"pick_{slug}", on_click=on_feature, args=(name,))


def render_featured(sample: Dict[str, Any], names: List[str], lang: str) -> None:
    name = sample["file"]
    at = names.index(name)
    with st.container(key="featured"):
        st.html(front_card_html(sample, report_for(sample)))
        if len(names) > 1:
            before, after = names[at - 1], names[(at + 1) % len(names)]
            previous, following = text("previous_sample", lang), text("next_sample", lang)
            st.button(previous, key="prev", on_click=on_feature, args=(before,))
            st.button(following, key="next", on_click=on_feature, args=(after,))
        st.selectbox(
            text("inspect", lang),
            SECTIONS[:3],
            key=INSPECT_KEY,
            format_func=option_label,
            on_change=on_inspect,
        )
        st.selectbox(
            text("risk_filter", lang),
            (ALL_FLAGS, CRITICAL_ONLY),
            key=RISK_KEY,
            format_func=option_label,
        )
        st.selectbox(
            text("export", lang),
            (BOTH_FORMATS, "Markdown", "JSON"),
            key=EXPORT_KEY,
            format_func=option_label,
        )
        st.button(
            text("analyze", lang),
            key="analyze",
            on_click=on_analyze,
            args=(name,),
            use_container_width=True,
        )


def render_how(lang: str) -> None:
    steps = "".join(
        f"<div><b>{number}</b><strong>{text(f'how_{number}_title', lang)}</strong>"
        f"<p>{text(f'how_{number}_text', lang)}</p></div>"
        for number in (1, 2, 3)
    )
    st.html(
        f'<div id="how"></div><div class="pc-kicker">{text("nav_how", lang)}</div>'
        f'<div class="pc-how">{steps}</div>'
    )
    st.caption(text("how_privacy", lang))


def render_report_bar(active: Dict[str, Any], lang: str) -> None:
    label = text("sample_report" if active["kind"] == "sample" else "your_report", lang)
    st.html(f'<div id="report" class="pc-kicker">{label}</div>')
    left, right = st.columns([3, 1.2], vertical_alignment="center")
    left.html(f'<span class="pc-code">{safe_text(shorten(active["name"], 120))}</span>')
    right.button(
        text("close_report", lang), key="plain_close", on_click=on_clear, use_container_width=True
    )


def render_flags(report: AnalysisReport, query: str, critical_only: bool) -> None:
    total, lang = len(report.flags), report.lang
    if not total:
        st.header(text("no_flags", lang), anchor=False)
        st.write(text("nothing_matched", lang))
        return
    heading = "flags_found_one" if total == 1 else "flags_found"
    st.header(text(heading, lang, count=total), anchor=False)
    shown = visible_flags(report, query, critical_only)
    if len(shown) < total:
        # Never hide warnings silently.
        st.warning(text("hiding_flags", lang, hidden=total - len(shown), total=total))
        st.button(text("show_all_flags", lang), key="plain_all", on_click=on_show_all)
    for category in Category:
        cards = "".join(flag_card_html(flag, lang) for flag in shown if flag.category is category)
        if cards:
            st.subheader(category_label(category, lang), anchor=False)
            st.html(f'<div class="pc-grid">{cards}</div>')


def render_headers(report: AnalysisReport, query: str) -> None:
    headers = report.email.headers.items()
    rows = [(name, safe_text(value)) for name, value in headers if matches(query, name, value)]
    if rows:
        st.html(table_html(rows))
    else:
        st.write(text("no_header_match" if query else "no_sender_details", report.lang))


def render_authentication(report: AnalysisReport) -> None:
    if not report.email.auth.header_present:
        st.write(text("no_auth_record", report.lang))
    st.html(auth_html(report))
    st.caption(text("auth_caption", report.lang))


def render_links(links: List[LinkInfo], query: str, lang: str) -> None:
    if not links:
        st.write(text("no_links", lang))
        return
    suspicious = sum(link.suspicious for link in links)
    count = "links_count_one" if len(links) == 1 else "links_count"
    counted = text(count, lang, count=len(links), suspicious=suspicious)
    st.write(f"{counted} {text('links_defanged', lang)}")
    found = [
        link for link in links if matches(query, link.url, link.text, link.found_in, *link.reasons)
    ]
    if len(found) < len(links):
        st.write(text("search_hiding", lang, count=len(links) - len(found)))
    ordered = sorted(found, key=lambda item: not item.suspicious)[:MAX_ITEMS]
    if ordered:
        cards = "".join(link_html(link, lang) for link in ordered)
        st.html(f'<div class="pc-grid">{cards}</div>')
    if len(found) > MAX_ITEMS:
        st.caption(text("first_suspicious", lang, count=MAX_ITEMS))


def render_attachments(items: List[AttachmentInfo], lang: str) -> None:
    if not items:
        st.write(text("no_attachments", lang))
        return
    st.write(text("attachments_listed", lang))
    for item in items[:MAX_ITEMS]:
        st.html(attachment_html(item, lang))
    if len(items) > MAX_ITEMS:
        st.caption(text("first_items", lang, count=MAX_ITEMS))


def render_body(report: AnalysisReport) -> None:
    body = (report.email.text_body or report.email.visible_text).strip()
    if not body:
        st.write(text("no_text", report.lang))
        return
    st.caption(text("text_only", report.lang))
    st.html(f'<pre class="pc-body">{safe_text(body[:MAX_BODY_CHARS])}</pre>')
    if len(body) > MAX_BODY_CHARS:
        st.caption(text("text_cut", report.lang, count=f"{MAX_BODY_CHARS:,}"))


def render_preview(report: AnalysisReport, query: str) -> None:
    st.header(text("look_inside", report.lang), anchor=False)
    if st.session_state.get(SECTION_KEY) not in SECTIONS:
        st.session_state[SECTION_KEY] = SECTIONS[0]
    section = st.radio(
        text("part_of_email", report.lang),
        SECTIONS,
        key=SECTION_KEY,
        format_func=option_label,
        horizontal=True,
        label_visibility="collapsed",
    )
    if section == "Headers":
        render_headers(report, query)
    elif section == "Links":
        render_links(report.email.links, query, report.lang)
    elif section == "Authentication":
        render_authentication(report)
    elif section == "Attachments":
        render_attachments(report.email.attachments, report.lang)
    else:
        render_body(report)


def report_filename(source: str, extension: str) -> str:
    stem = re.sub(r"[^A-Za-z0-9_-]+", "_", Path(source).stem).strip("_")[:60]
    return f"{stem or 'email'}_report.{extension}"


def render_downloads(report: AnalysisReport, choice: str, redact: bool) -> None:
    lang = report.lang
    if redact:
        report = redact_report(report)  # also replaces the file name used below
    st.header(text("save_report", lang), anchor=False)
    left, right, _ = st.columns([1, 1, 0.8])
    if choice != "JSON":
        left.download_button(
            text("download_md", lang),
            to_markdown(report),
            file_name=report_filename(report.source, "md"),
            mime="text/markdown",
            use_container_width=True,
        )
    if choice != "Markdown":
        (right if choice == BOTH_FORMATS else left).download_button(
            text("download_json", lang),
            to_json(report),
            file_name=report_filename(report.source, "json"),
            mime="application/json",
            use_container_width=True,
        )
    st.caption(text("redact_on" if redact else "redact_off", lang))
    st.caption(text("always_all_flags", lang))


def looks_like_email(report: AnalysisReport) -> bool:
    email = report.email
    return any((email.sender.email, email.sender.display_name, email.subject, email.to, email.date))


def analyze_active(active: Dict[str, Any], lang: str) -> Tuple[Optional[AnalysisReport], str]:
    """Return the report, or None and a friendly message."""
    if not active["data"].strip():
        return None, text("file_empty", lang)
    try:
        report = analyze_bytes(active["data"], source=active["name"], lang=lang)
    except MissingDependencyError:
        return None, text("file_msg", lang)
    except Exception:  # a hostile file must never show the visitor a stack trace
        return None, text("file_unreadable", lang)
    if not looks_like_email(report):
        return None, text("file_not_email", lang)
    return report, ""


def render_report(report: AnalysisReport, query: str) -> None:
    left, right = st.columns([1.25, 1])
    left.html(verdict_html(report))
    right.html(advice_html(report.level, report.lang))
    render_flags(report, query, st.session_state.get(RISK_KEY) == CRITICAL_ONLY)
    st.header(text("score_source", report.lang), anchor=False)
    st.html(category_scores_html(report))
    if report.critical_flags:
        st.caption(text("score_critical", report.lang, floor=CRITICAL_FLOOR))
    else:
        st.caption(text("score_limits", report.lang))
    render_preview(report, query)
    choice = st.session_state.get(EXPORT_KEY, BOTH_FORMATS)
    render_downloads(report, choice, bool(st.session_state.get(REDACT_KEY)))


def main() -> None:
    st.set_page_config(page_title="Phishing Email Checker", layout="wide")
    lang = current_lang()
    modified = max(path.stat().st_mtime for path in UI_DIR.rglob("*") if path.is_file())
    st.markdown(page_css(modified, lang, msg_support_available()), unsafe_allow_html=True)
    active = st.session_state.get(ACTIVE_KEY)
    report, problem = analyze_active(active, lang) if active else (None, "")
    query = st.session_state.get(SEARCH_KEY, "").strip()
    render_tools(lang)
    render_nav(report, lang)
    render_hero(lang)
    render_carousel(query, lang)
    if active:
        render_report_bar(active, lang)
        if report:
            render_report(report, query)
        else:
            st.error(problem)
    render_how(lang)
    scroll_once()


if __name__ == "__main__":
    main()
