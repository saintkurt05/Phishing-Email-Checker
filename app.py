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

from phishing_checker import analyze_bytes, defang, to_json, to_markdown  # noqa: E402
from phishing_checker.scoring import CATEGORY_CAPS  # noqa: E402
from phishing_checker.models import (  # noqa: E402
    AnalysisReport,
    AttachmentInfo,
    Category,
    LinkInfo,
    RedFlag,
    RiskLevel,
    Severity,
)

ACTIVE_KEY = "active_input"  # {"kind": "upload" | "sample", "name": str, "data": bytes}
SCROLL_KEY = "scroll_to"
FEATURED_KEY = "featured_sample"
SEARCH_KEY = "search"
INSPECT_KEY = "inspect"
RISK_KEY = "risk_filter"
EXPORT_KEY = "export"
SECTION_KEY = "section"
UPLOAD_ROUND_KEY = "upload_round"  # changing the uploader's key is how Streamlit empties it
MAX_BODY_CHARS = 20_000
MAX_ITEMS = 100

SECTIONS = ("Headers", "Links", "Authentication", "Attachments", "Message")
ALL_FLAGS, CRITICAL_ONLY = "All flags", "Critical only"
BOTH_FORMATS = "Both formats"

# Original artwork in ui/art, one drawing per sample.
ART = {
    "01_gcash_verification.eml": "phone",
    "02_bank_security_alert.eml": "shield",
    "03_maya_promo.eml": "gift",
    "04_parcel_delivery.eml": "parcel",
    "05_legitimate_newsletter.eml": "letter",
}
DEFAULT_ART = "letter"

AUTH_CHECKS: Tuple[Tuple[str, str, str], ...] = (
    ("spf", "SPF", "Was it sent from a server this domain allows?"),
    ("dkim", "DKIM", "Does it carry a valid signature from a domain?"),
    ("dmarc", "DMARC", "Does the visible sender address match those checks?"),
)
AUTH_VERDICTS: Dict[str, Tuple[str, str]] = {
    "pass": ("Passed", "low"),
    "fail": ("Failed", "high"),
    "softfail": ("Probably failed", "medium"),
    "none": ("Not set up", "neutral"),
}

ADVICE: Dict[RiskLevel, Tuple[str, ...]] = {
    RiskLevel.HIGH: (
        "Do not click links, open attachments, or reply.",
        "Contact the company yourself, using its official app or the number on your card "
        "or its official website. Do not use contact details from this email.",
        "Report it to the company being imitated, and mark it as phishing in your email app. "
        "Then delete it.",
        "If you already gave a password, PIN, OTP or card details, contact your bank or e-wallet "
        "through its official app or number right away, and change that password.",
    ),
    RiskLevel.MEDIUM: (
        "Do not click links or open attachments until you have confirmed the email is real.",
        "Check with the company through its official app, or a number you found yourself.",
        "Never share an OTP, PIN or password, whatever reason the email gives.",
        "If the company says it did not send this, report it as phishing and delete it.",
    ),
    RiskLevel.LOW: (
        "A Low result is not a guarantee. New or careful scams can pass these checks.",
        "If you were not expecting this email, open the company's official app or type its "
        "address yourself instead of using the links.",
        "Never share an OTP, PIN or password by email.",
        "If something still feels wrong, ask the company through its official app or number, "
        "and report the email if it turns out to be fake.",
    ),
}


# ---------- Safe text and HTML helpers ----------

# Needs a host after "://", so prose such as "starts with http:// instead" stays readable.
_URL = re.compile(r"(?:https?|ftp)://[^\s<>\"'.,;)][^\s<>\"']*", re.IGNORECASE)
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
# Characters that reorder text on screen, used to disguise names such as "fdp.exe".
_BIDI = re.compile("[\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def safe_text(value: object) -> str:
    """Make untrusted text safe to place in HTML content or a quoted attribute."""
    text = _CONTROL.sub("", str(value).replace("\r\n", "\n"))
    text = _BIDI.sub(lambda m: f"[U+{ord(m.group()):04X}]", text)
    text = _URL.sub(lambda m: defang(m.group()), text)
    return html.escape(text, quote=True)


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


def plural(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def verdict_html(report: AnalysisReport) -> str:
    level, score = report.level.value, max(0, min(100, report.score))
    tone = level.lower()
    bands = (("low", 25, "Low"), ("medium", 35, "Medium"), ("high", 40, "High"))
    track = "".join(
        f'<span class="{f"pc-{name} pc-on" if name == tone else ""}" style="flex:{width}"></span>'
        for name, width, _ in bands
    )
    labels = "".join(
        f'<span class="{"pc-on" if name == tone else ""}" style="flex:{width}">{label}</span>'
        for name, width, label in bands
    )
    about = "".join(
        f"<div><dt>{label}</dt><dd>{safe_text(shorten(value) or 'Not given')}</dd></div>"
        for label, value in (
            ("From", report.email.headers.get("From", "")),
            ("Subject", report.email.subject),
        )
    )
    return (
        f'<div class="pc-panel pc-verdict pc-verdict-{tone}"><div class="pc-head">'
        f'{pill(f"{level} risk", tone, "pc-badge")}'
        f'<span class="pc-score"><strong>{score}</strong> out of 100</span></div>'
        f'<p class="pc-summary">{safe_text(report.summary)}</p>'
        f'<div class="pc-meter" role="img" aria-label="Risk score {score} out of 100, {level} risk">'
        f'{track}<i style="left:{score}%"></i></div>'
        f'<div class="pc-bands" aria-hidden="true">{labels}</div>'
        f'<dl class="pc-about">{about}</dl></div>'
    )


def shorten(value: str, limit: int = 200) -> str:
    return value if len(value) <= limit else value[:limit].rstrip() + "..."


def advice_html(level: RiskLevel) -> str:
    steps = "".join(f"<li><span>{safe_text(step)}</span></li>" for step in ADVICE[level])
    return (
        '<div class="pc-panel pc-mint"><h2 class="pc-in">What to do now</h2>'
        f'<ol class="pc-steps">{steps}</ol></div>'
    )


def category_scores_html(report: AnalysisReport) -> str:
    bars = []
    for category in Category:
        points, cap = report.category_scores.get(category, 0), CATEGORY_CAPS[category]
        bars.append(
            f'<div><div class="pc-bar-text"><span>{safe_text(category.label)}</span>'
            f"<span><strong>{points}</strong> of {cap}</span></div>"
            f'<div class="pc-bar" aria-hidden="true"><i style="width:{100 * points // cap}%"></i>'
            "</div></div>"
        )
    return f'<div class="pc-panel pc-bars">{"".join(bars)}</div>'


def flag_card_html(flag: RedFlag) -> str:
    severity = flag.severity.value
    tone = "info" if severity == "low" else severity  # green would read as "all good"
    evidence = ""
    if flag.evidence:
        evidence = '<p class="pc-label">What we saw</p>' + bullet_list(flag.evidence, code=True)
    return (
        '<div class="pc-card"><div class="pc-head">'
        f'<span class="pc-title">{safe_text(flag.title)}</span>'
        f'{pill(f"{severity.capitalize()} severity", tone)}</div>'
        f"<p>{safe_text(flag.explanation)}</p>"
        "<details><summary>Why it matters and what we saw</summary>"
        f"<p>{safe_text(flag.why_it_matters)}</p>{evidence}</details></div>"
    )


def link_html(link: LinkInfo) -> str:
    status = pill("Suspicious", "high") if link.suspicious else pill("No issue found", "neutral")
    shown = f"<p>Text shown in the email: {safe_text(link.text)}</p>" if link.text else ""
    reasons = bullet_list(link.reasons) if link.reasons else ""
    address = html.escape(defang(_CONTROL.sub("", link.url)), quote=True)
    bad = " pc-bad" if link.suspicious else ""
    return (
        f'<div class="pc-card">{status}<p class="pc-first">Goes to: <span class="pc-code{bad}">{address}</span></p>'
        f"{shown}{reasons}</div>"
    )


def attachment_html(item: AttachmentInfo) -> str:
    status = pill("Risky", "high") if item.suspicious else pill("No issue found", "neutral")
    reasons = bullet_list(item.reasons) if item.reasons else ""
    details = f"{item.content_type or 'unknown type'}, {item.size:,} bytes"
    return (
        f'<div class="pc-card">{status}<p class="pc-first"><span class="pc-code">{safe_text(item.filename)}</span></p>'
        f"<p>{safe_text(details)}</p>{reasons}</div>"
    )


def auth_html(report: AnalysisReport) -> str:
    rows = []
    for field, name, question in AUTH_CHECKS:
        verdict: Optional[str] = getattr(report.email.auth, field)
        if verdict is None:
            label, tone = "Not reported", "neutral"
        else:
            label, tone = AUTH_VERDICTS.get(verdict, (f"Unclear ({verdict})", "medium"))
        rows.append((name, f"{pill(label, tone)}<br>{question}"))
    return table_html(rows)


# ---------- Carousel cards ----------


def auth_summary(report: AnalysisReport) -> str:
    """SPF and DKIM in a few words, for example "Fail / None"."""
    names = {"pass": "Pass", "fail": "Fail", "softfail": "Soft fail", "none": "None"}
    auth = report.email.auth
    return " / ".join("No data" if v is None else names.get(v, "Unclear") for v in (auth.spf, auth.dkim))


def risk_pill(report: AnalysisReport) -> str:
    return pill(f"{report.level.value} {report.score}", report.level.value.lower())


def side_card_html(sample: Dict[str, Any], report: AnalysisReport) -> str:
    links, files = report.email.links, report.email.attachments
    risky_files = sum(item.suspicious for item in files)
    stats = (
        ("Risk score", risk_pill(report)),
        ("SPF / DKIM", safe_text(auth_summary(report))),
        ("Flagged links", f"{sum(link.suspicious for link in links)} of {len(links)}"),
        ("Attachments", f"{risky_files} risky" if risky_files else str(len(files))),
    )
    rows = "".join(f"<div><dt>{label}</dt><dd>{value}</dd></div>" for label, value in stats)
    return (
        f'<div class="pc-side"><div class="pc-art pc-art-{art_for(sample)}"></div>'
        f'<h3 class="pc-name">{safe_text(sample["title"])}</h3><dl class="pc-stats">{rows}</dl></div>'
    )


def front_card_html(sample: Dict[str, Any], report: AnalysisReport) -> str:
    level = report.level.value
    return (
        f'<div class="pc-front"><div class="pc-art pc-art-{art_for(sample)}"></div>'
        f'{pill(f"{level} risk, {report.score} of 100", level.lower())}'
        f'<h3>{safe_text(sample["title"])}</h3></div>'
    )


def art_for(sample: Dict[str, Any]) -> str:
    return ART.get(sample["file"], DEFAULT_ART)


def carousel_window(files: List[str], featured: str) -> List[str]:
    """Up to four files in order around the ring, with the featured one second."""
    at = files.index(featured)
    if len(files) == 1:
        return [featured]
    return [files[(at + step) % len(files)] for step in range(-1, min(len(files), 4) - 1)]


# ---------- Search ----------


def matches(query: str, *texts: str) -> bool:
    """Case-insensitive, and finds bad[.]site when the visitor types bad.site or the reverse."""
    wanted = query.strip().casefold().replace("[.]", ".")
    return wanted in "\n".join(texts).casefold().replace("[.]", ".")


def sample_matches(query: str, sample: Dict[str, Any], report: AnalysisReport) -> bool:
    return matches(
        query,
        sample["title"],
        sample["description"],
        f"{report.level.value} risk",
        *report.email.headers.values(),
        *(link.domain for link in report.email.links),
        *(flag.title for flag in report.flags),
    )


def visible_flags(report: AnalysisReport, query: str, critical_only: bool) -> List[RedFlag]:
    return [
        flag
        for flag in report.flags
        if (not critical_only or flag.severity is Severity.HIGH)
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
def page_css(modified: float) -> str:
    """Cached. `modified` reloads the design when a stylesheet or drawing changes."""

    def data_uri(name: str) -> str:
        encoded = base64.b64encode((UI_DIR / "art" / f"{name}.svg").read_bytes()).decode()
        return f'url("data:image/svg+xml;base64,{encoded}")'

    art = "".join(
        f".pc-art-{name}{{background-image:{data_uri(name)}}}" for name in sorted(set(ART.values()))
    )
    css = (UI_DIR / "styles.css").read_text(encoding="utf-8")
    return f"<style>{css}\n:root{{--pattern:{data_uri('pattern')}}}{art}</style>"


@st.cache_resource(show_spinner=False)
def sample_report(name: str, modified: float) -> AnalysisReport:
    """Cached so that turning the carousel is instant. `modified` refreshes edited samples."""
    return analyze_bytes((SAMPLES_DIR / name).read_bytes(), source=name)


def report_for(sample: Dict[str, Any]) -> AnalysisReport:
    return sample_report(sample["file"], (SAMPLES_DIR / sample["file"]).stat().st_mtime)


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


def render_nav(report: Optional[AnalysisReport]) -> None:
    with st.container(key="nav"):
        left, middle, right, menu = st.columns([4.6, 3.4, 1.7, 0.6], vertical_alignment="center")
        left.html(
            f'<div class="pc-nav" id="top"><span class="pc-mark">{icon("shield")}</span>'
            '<a class="pc-link" href="#top">Checker</a><a class="pc-link" href="#samples">Samples</a>'
            '<a class="pc-link" href="#how">How it works</a></div>'
        )
        middle.text_input(
            "Search samples, headers and domains",
            key=SEARCH_KEY,
            placeholder="SEARCH",
            label_visibility="collapsed",
        )
        count = len(report.flags) if report else 0
        badge = f'<span class="pc-count{" pc-count-on" if count else ""}">{count}</span>'
        if report:
            right.html(f'<a class="pc-link pc-flagged" href="#report">{badge}My report</a>')
        else:
            right.html(f'<span class="pc-flagged pc-muted">{badge}My report</span>')
        with menu.popover("Menu", icon=":material/menu:"):
            render_menu(report is not None)


def render_menu(has_report: bool) -> None:
    st.markdown("**How do I get an .eml file?**")
    st.markdown(
        "- **Gmail on a computer:** open the email, click the three dots, then "
        "**Download message**.\n"
        "- **Apple Mail:** select the email, then **File**, **Save As**, and choose "
        "**Raw Message Source**.\n"
        "- **Outlook:** look for **Download** or **Save as** in the email's menu and "
        "choose the EML format if it is offered."
    )
    st.caption("Saving the file does not open its links or attachments.")
    if has_report:
        st.button("Close the report", key="plain_clear", on_click=on_clear)


def render_hero() -> None:
    with st.container(key="hero"):
        left, right = st.columns([1, 1.7])
        with left:
            st.html(
                '<div class="pc-tag"><strong>Got a strange email?</strong>'
                "<span>Drop the .eml file</span></div>"
            )
            st.file_uploader(
                "Upload an .eml file",
                type=["eml"],
                key=uploader_key(),
                on_change=on_upload,
                label_visibility="collapsed",
            )
            st.html(
                f'<p class="pc-notice">{icon("medium")}<span><strong>Do not upload emails with '
                "private information.</strong> Files are sent to the server running this app.</span></p>"
            )
        right.html(
            '<div class="pc-hero"><h1>Check before <br>you click</h1>'
            "<p>Get a risk level, the warning signs in plain words, and what to do next. "
            "Links and attachments are never opened.</p>"
            '<a class="pc-link pc-cta" href="#samples">Try a sample</a></div>'
        )


def render_carousel(query: str) -> None:
    st.html('<div id="samples"></div>')
    samples = {s["file"]: s for s in load_samples()}
    found = [name for name, s in samples.items() if sample_matches(query, s, report_for(s))]
    if not found:
        if samples:
            st.write("No sample matches your search.")
            st.button("Show all samples", key="plain_samples", on_click=on_show_all)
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
                    render_featured(samples[name], found)
                else:
                    render_side(samples[name])


def render_side(sample: Dict[str, Any]) -> None:
    name = sample["file"]
    slug = Path(name).stem
    with st.container(key=f"side_{slug}"):
        st.html(side_card_html(sample, report_for(sample)))
        st.button(f"Show {sample['title']}", key=f"pick_{slug}", on_click=on_feature, args=(name,))


def render_featured(sample: Dict[str, Any], names: List[str]) -> None:
    name = sample["file"]
    at = names.index(name)
    with st.container(key="featured"):
        st.html(front_card_html(sample, report_for(sample)))
        if len(names) > 1:
            before, after = names[at - 1], names[(at + 1) % len(names)]
            st.button("Previous sample", key="prev", on_click=on_feature, args=(before,))
            st.button("Next sample", key="next", on_click=on_feature, args=(after,))
        st.selectbox("Inspect", SECTIONS[:3], key=INSPECT_KEY, on_change=on_inspect)
        st.selectbox("Risk filter", (ALL_FLAGS, CRITICAL_ONLY), key=RISK_KEY)
        st.selectbox("Export", (BOTH_FORMATS, "Markdown", "JSON"), key=EXPORT_KEY)
        st.button(
            "Analyze email", key="analyze", on_click=on_analyze, args=(name,), use_container_width=True
        )


def render_how() -> None:
    st.html(
        '<div id="how"></div><div class="pc-kicker">How it works</div>'
        '<div class="pc-how">'
        "<div><b>1</b><strong>Save the email</strong><p>Download the suspicious message as an .eml "
        "file. The menu at the top shows how.</p></div>"
        "<div><b>2</b><strong>Drop it here</strong><p>The sender, identity checks, links, wording and "
        "attachments are read as text. Nothing is opened.</p></div>"
        "<div><b>3</b><strong>Read the reasons</strong><p>Each red flag is explained in plain words, "
        "with what to do next.</p></div></div>"
    )
    st.caption(
        "Your file is processed on the machine running this app. The app does not save it or send "
        "it to any other service. Samples are made up and contain no working scam links."
    )


def render_report_bar(active: Dict[str, Any]) -> None:
    label = "Sample report" if active["kind"] == "sample" else "Your report"
    st.html(f'<div id="report" class="pc-kicker">{label}</div>')
    left, right = st.columns([3, 1.2], vertical_alignment="center")
    left.html(f'<span class="pc-code">{safe_text(shorten(active["name"], 120))}</span>')
    right.button("Close report", key="plain_close", on_click=on_clear, use_container_width=True)


def render_flags(report: AnalysisReport, query: str, critical_only: bool) -> None:
    total = len(report.flags)
    st.header(f"{plural(total, 'red flag')} found" if total else "No red flags found", anchor=False)
    if not total:
        st.write("Nothing in this email matched our warning signs.")
        return
    shown = visible_flags(report, query, critical_only)
    if len(shown) < total:
        # Never hide warnings silently.
        st.warning(f"Your search or risk filter is hiding {total - len(shown)} of {total} red flags.")
        st.button("Show all red flags", key="plain_all", on_click=on_show_all)
    for category in Category:
        cards = "".join(flag_card_html(flag) for flag in shown if flag.category is category)
        if cards:
            st.subheader(category.label, anchor=False)
            st.html(f'<div class="pc-grid">{cards}</div>')


def render_headers(report: AnalysisReport, query: str) -> None:
    headers = report.email.headers.items()
    rows = [(name, safe_text(value)) for name, value in headers if matches(query, name, value)]
    if rows:
        st.html(table_html(rows))
    else:
        st.write("No headers match your search." if query else "No sender details were found.")


def render_authentication(report: AnalysisReport) -> None:
    if not report.email.auth.header_present:
        st.write("The file has no record of these checks, so we cannot confirm who sent it.")
    st.html(auth_html(report))
    st.caption("A pass shows which domain sent the email. It does not prove the sender is honest.")


def render_links(links: List[LinkInfo], query: str) -> None:
    if not links:
        st.write("No links found.")
        return
    suspicious = sum(link.suspicious for link in links)
    st.write(
        f"{plural(len(links), 'link')} found, {suspicious} suspicious. Addresses are altered "
        "(hxxp, [.]) so nobody can open them by accident."
    )
    found = [link for link in links if matches(query, link.url, link.text, *link.reasons)]
    if len(found) < len(links):
        st.write(f"Your search is hiding {len(links) - len(found)} of them.")
    ordered = sorted(found, key=lambda item: not item.suspicious)[:MAX_ITEMS]
    if ordered:
        st.html(f'<div class="pc-grid">{"".join(link_html(link) for link in ordered)}</div>')
    if len(found) > MAX_ITEMS:
        st.caption(f"Showing the first {MAX_ITEMS}, suspicious ones first.")


def render_attachments(items: List[AttachmentInfo]) -> None:
    if not items:
        st.write("No attachments found.")
        return
    st.write("Attachments are listed only. This app never opens them.")
    for item in items[:MAX_ITEMS]:
        st.html(attachment_html(item))
    if len(items) > MAX_ITEMS:
        st.caption(f"Showing the first {MAX_ITEMS}.")


def render_body(report: AnalysisReport) -> None:
    body = (report.email.text_body or report.email.visible_text).strip()
    if not body:
        st.write("This email has no readable text.")
        return
    st.caption("Plain text only. Images, formatting and working links are left out for safety.")
    st.html(f'<pre class="pc-body">{safe_text(body[:MAX_BODY_CHARS])}</pre>')
    if len(body) > MAX_BODY_CHARS:
        st.caption(f"Only the first {MAX_BODY_CHARS:,} characters are shown.")


def render_preview(report: AnalysisReport, query: str) -> None:
    st.header("Look inside the email safely", anchor=False)
    if st.session_state.get(SECTION_KEY) not in SECTIONS:
        st.session_state[SECTION_KEY] = SECTIONS[0]
    section = st.radio(
        "Part of the email", SECTIONS, key=SECTION_KEY, horizontal=True, label_visibility="collapsed"
    )
    if section == "Headers":
        render_headers(report, query)
    elif section == "Links":
        render_links(report.email.links, query)
    elif section == "Authentication":
        render_authentication(report)
    elif section == "Attachments":
        render_attachments(report.email.attachments)
    else:
        render_body(report)


def report_filename(source: str, extension: str) -> str:
    stem = re.sub(r"[^A-Za-z0-9_-]+", "_", Path(source).stem).strip("_")[:60]
    return f"{stem or 'email'}_report.{extension}"


def render_downloads(report: AnalysisReport, choice: str) -> None:
    st.header("Save the report", anchor=False)
    left, right, _ = st.columns([1, 1, 0.8])
    if choice != "JSON":
        left.download_button(
            "Download as Markdown",
            to_markdown(report),
            file_name=report_filename(report.source, "md"),
            mime="text/markdown",
            use_container_width=True,
        )
    if choice != "Markdown":
        (right if choice == BOTH_FORMATS else left).download_button(
            "Download as JSON",
            to_json(report),
            file_name=report_filename(report.source, "json"),
            mime="application/json",
            use_container_width=True,
        )
    st.caption("The saved report always includes every red flag, even when a filter is on.")


def looks_like_email(report: AnalysisReport) -> bool:
    email = report.email
    return any((email.sender.email, email.sender.display_name, email.subject, email.to, email.date))


def analyze_active(active: Dict[str, Any]) -> Tuple[Optional[AnalysisReport], str]:
    """Return the report, or None and a friendly message."""
    if not active["data"].strip():
        return None, "This file is empty. Save the email again and try once more."
    try:
        report = analyze_bytes(active["data"], source=active["name"])
    except Exception:  # a hostile file must never show the visitor a stack trace
        return None, "We could not read this file. Save the email again as .eml and try once more."
    if not looks_like_email(report):
        return None, "This does not look like an email file. Please choose a file saved as .eml."
    return report, ""


def render_report(report: AnalysisReport, query: str) -> None:
    left, right = st.columns([1.25, 1])
    left.html(verdict_html(report))
    right.html(advice_html(report.level))
    render_flags(report, query, st.session_state.get(RISK_KEY) == CRITICAL_ONLY)
    st.header("Where the score comes from", anchor=False)
    st.html(category_scores_html(report))
    st.caption("Each category has a limit, and the total stops at 100.")
    render_preview(report, query)
    render_downloads(report, st.session_state.get(EXPORT_KEY, BOTH_FORMATS))


def main() -> None:
    st.set_page_config(page_title="Phishing Email Checker", layout="wide")
    modified = max(path.stat().st_mtime for path in UI_DIR.rglob("*") if path.is_file())
    st.markdown(page_css(modified), unsafe_allow_html=True)
    active = st.session_state.get(ACTIVE_KEY)
    report, problem = analyze_active(active) if active else (None, "")
    query = st.session_state.get(SEARCH_KEY, "").strip()
    render_nav(report)
    render_hero()
    render_carousel(query)
    if active:
        render_report_bar(active)
        if report:
            render_report(report, query)
        else:
            st.error(problem)
    render_how()
    scroll_once()


if __name__ == "__main__":
    main()
