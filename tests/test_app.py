"""Tests for the Streamlit UI: page flow, and safe rendering of hostile email content."""

from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from pathlib import Path
from typing import List

import pytest

pytest.importorskip("streamlit")
from streamlit.delta_generator import DeltaGenerator  # noqa: E402
from streamlit.testing.v1 import AppTest  # noqa: E402

import app  # noqa: E402
from phishing_checker import analyze_bytes  # noqa: E402
from phishing_checker.models import (  # noqa: E402
    AttachmentInfo,
    Category,
    LinkInfo,
    RedFlag,
    Severity,
)

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = json.loads((ROOT / "samples" / "manifest.json").read_text(encoding="utf-8"))

SCRIPT = "<script>alert(1)</script>"
QUOTE_BREAK = '" onmouseover="alert(1)" x=\''
MARKDOWN = "[click me](http://evil.invalid/a) ![x](http://evil.invalid/p.png)"
HOSTILE = [SCRIPT, QUOTE_BREAK, MARKDOWN, "<img src=x onerror=alert(1)>"]


def new_app() -> AppTest:
    return AppTest.from_file(str(ROOT / "app.py"), default_timeout=20)


def run_with(data: bytes, name: str = "mail.eml") -> AppTest:
    """AppTest cannot drop a file, so start from the state an upload leaves behind."""
    at = new_app()
    at.session_state[app.ACTIVE_KEY] = {"kind": "upload", "name": name, "data": data}
    return at.run()


def open_sample(sample: dict) -> AppTest:
    """Bring a sample to the front of the carousel, then press Analyze email."""
    at = new_app()
    at.session_state[app.FEATURED_KEY] = sample["file"]
    return at.run().button(key="analyze").click().run()


def flag_cards(at: AppTest) -> int:
    return html_of(at).count("pc-title")


def html_of(at: AppTest) -> str:
    return "\n".join(element.proto.body for element in at.get("html"))


class TagCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: List[str] = []
        self.attributes: List[str] = []

    def handle_starttag(self, tag, attrs) -> None:
        self.tags.append(tag)
        # Our own in-page links (#samples) are the only ones allowed.
        own = tag == "a" and re.fullmatch("#[a-z]+", dict(attrs).get("href") or "")
        if tag == "a" and not own:
            self.tags.append("outside link")
        self.attributes.extend(name for name, _ in attrs if not (own and name == "href"))


def assert_inert(markup: str) -> None:
    parsed = TagCollector()
    parsed.feed(markup)
    assert not {"script", "img", "outside link", "iframe", "form"} & set(parsed.tags)
    assert not [
        name for name in parsed.attributes if name.startswith("on") or name in ("href", "src")
    ]
    assert not re.search(r"https?://\w", markup)  # every address is defanged


def test_empty_state_loads() -> None:
    at = new_app().run()
    assert not at.exception
    assert "pc-verdict" not in html_of(at)
    assert "Check before" in html_of(at)
    assert at.button(key="analyze").label == "Analyze email"


@pytest.mark.parametrize("sample", SAMPLES, ids=lambda s: s["file"])
def test_sample_shows_expected_level(sample) -> None:
    at = open_sample(sample)
    assert not at.exception
    assert not at.error
    assert f"{sample['expected_level']} risk</span>" in html_of(at)
    assert_inert(html_of(at))


def test_close_report_returns_to_empty_state() -> None:
    at = open_sample(SAMPLES[0])
    next(b for b in at.button if b.label == "Close report").click().run()
    assert not at.exception
    assert "pc-verdict" not in html_of(at)


def test_most_recent_action_wins(monkeypatch) -> None:
    class Upload:
        name = "mine.eml"

        def getvalue(self) -> bytes:
            return b"Subject: hi\n\nhello"

    state = {app.uploader_key(): Upload(), app.RISK_KEY: app.CRITICAL_ONLY, app.SEARCH_KEY: "x"}
    monkeypatch.setattr(app.st, "session_state", state)
    app.on_upload()
    assert state[app.ACTIVE_KEY]["name"] == "mine.eml"

    # A new file must never open with some of its warnings filtered out.
    assert state[app.RISK_KEY] == app.ALL_FLAGS
    assert state[app.SEARCH_KEY] == ""

    old_key = app.uploader_key()
    app.on_analyze(SAMPLES[1]["file"])
    assert state[app.ACTIVE_KEY]["name"] == SAMPLES[1]["file"]
    assert app.uploader_key() != old_key  # the uploader is emptied

    state[app.uploader_key()] = None  # removing an uploaded file
    app.on_upload()
    assert app.ACTIVE_KEY not in state


@pytest.mark.parametrize("data", [b"", b" \n\n", b"\x89PNG\r\n\x1a\n\x00\x00\xff\xfe"])
def test_unreadable_file_shows_friendly_error(data: bytes) -> None:
    at = run_with(data)
    assert not at.exception
    assert len(at.error) == 1


@pytest.mark.parametrize("text", HOSTILE)
def test_helpers_escape_hostile_text(text: str) -> None:
    flag = RedFlag("x", Category.LINKS, Severity.HIGH, text, text, text, 1, [text])
    markup = "".join(
        (
            app.flag_card_html(flag),
            app.link_html(LinkInfo(url="http://evil.invalid/" + text, text=text, reasons=[text])),
            app.attachment_html(AttachmentInfo(text, text, 1, [text])),
            app.table_html([(text, app.safe_text(text))]),
            app.pill(text, "low"),
        )
    )
    assert_inert(markup)


def test_hostile_email_is_inert_on_the_page() -> None:
    mail = (
        f'From: "{SCRIPT}" <a@evil.invalid>\nTo: b@example.com\nSubject: {MARKDOWN} {SCRIPT}\n'
        "Authentication-Results: mx.example.com; spf=<img>; dkim=none\n"
        "Content-Type: text/html\n\n"
        f"<p>{MARKDOWN}</p><a href='http://evil.invalid/\"><script>x</script>'>hi</a>"
        "<img src='http://evil.invalid/p.png'>"
    ).encode()
    at = run_with(mail, name=f"{SCRIPT}{MARKDOWN}.eml")
    assert not at.exception
    assert not at.error
    assert_inert(html_of(at))
    # Only our own fixed text may go through Streamlit's Markdown renderer.
    assert "evil" not in " ".join(m.value for m in at.markdown)


def test_text_direction_tricks_are_made_visible() -> None:
    assert app.safe_text("invoice\u202efdp.exe") == "invoice[U+202E]fdp.exe"


def test_report_filename_is_plain() -> None:
    report = analyze_bytes(b"From: a@example.com\nSubject: x\n\nhi", source="../a b<c>.eml")
    assert app.report_filename(report.source, "md") == "a_b_c_report.md"
    assert app.report_filename("???.eml", "json") == "email_report.json"


def test_low_severity_flag_does_not_look_like_an_all_clear() -> None:
    flag = RedFlag("x", Category.LINKS, Severity.LOW, "t", "e", "w", 1)
    markup = app.flag_card_html(flag)
    assert "Low severity" in markup
    assert "pc-low" not in markup


def test_carousel_reaches_every_sample() -> None:
    at = new_app().run()
    seen = set()
    for _ in SAMPLES:
        front = next(h for h in at.get("html") if "pc-front" in h.proto.body).proto.body
        seen |= {s["title"] for s in SAMPLES if s["title"] in front}
        at.button(key="next").click().run()
    assert seen == {s["title"] for s in SAMPLES}


@pytest.mark.parametrize(
    "files, featured, expected",
    [
        ("abcde", "a", "abcd"),
        ("abcde", "b", "abcd"),
        ("abcde", "d", "abcd"),
        ("abcde", "e", "bcde"),
        ("abc", "a", "abc"),
        ("a", "a", "a"),
    ],
)
def test_carousel_window(files: str, featured: str, expected: str) -> None:
    assert "".join(app.carousel_window(list(files), featured)) == expected


def test_arrow_moves_the_featured_card_to_the_next_box() -> None:
    def boxes(at: AppTest) -> list:
        bodies = [h.proto.body for h in at.get("html")]
        return ["pc-front" in b for b in bodies if "pc-front" in b or "pc-side" in b]

    at = new_app().run()
    before = boxes(at).index(True)
    at.button(key="next").click().run()
    assert boxes(at).index(True) == before + 1
    at.button(key="prev").click().run()
    assert boxes(at).index(True) == before


@pytest.mark.parametrize("sample", SAMPLES, ids=lambda s: s["file"])
def test_cards_show_the_real_risk_level(sample) -> None:
    report = analyze_bytes((ROOT / "samples" / sample["file"]).read_bytes())
    tone = sample["expected_level"].lower()
    for markup in (app.side_card_html(sample, report), app.front_card_html(sample, report)):
        assert f"pc-pill pc-{tone}" in markup
        assert f"{sample['expected_level']} " in markup  # in words, not color alone


def test_risk_filter_says_what_it_hides_and_can_be_undone() -> None:
    at = open_sample(SAMPLES[0])
    total = flag_cards(at)
    at.selectbox(key=app.RISK_KEY).select(app.CRITICAL_ONLY).run()
    shown = flag_cards(at)
    assert 0 < shown < total
    assert f"hiding {total - shown} of {total}" in at.warning[0].value
    at.button(key="plain_all").click().run()
    assert flag_cards(at) == total
    assert not at.warning


def test_search_filters_samples_and_report() -> None:
    at = new_app().run()
    at.text_input(key=app.SEARCH_KEY).set_value("lbc-parcel[.]invalid").run()
    assert "Fake parcel delivery notice" in html_of(at)
    assert "Fake Maya" not in html_of(at)
    at.button(key="analyze").click().run()
    assert at.text_input(key=app.SEARCH_KEY).value == ""  # a new report starts unfiltered
    at.text_input(key=app.SEARCH_KEY).set_value("no such words").run()
    assert not at.exception
    assert flag_cards(at) == 0
    assert "pc-verdict" in html_of(at)  # the verdict is never filtered away
    at.button(key="plain_all").click().run()
    assert flag_cards(at) > 0


def test_inspect_choice_opens_that_part_of_the_report() -> None:
    at = new_app().run()
    at.selectbox(key=app.INSPECT_KEY).select("Links").run()
    at.button(key="analyze").click().run()
    assert at.radio(key=app.SECTION_KEY).value == "Links"
    for section in app.SECTIONS:
        at.radio(key=app.SECTION_KEY).set_value(section).run()
        assert not at.exception


@pytest.mark.parametrize(
    "choice, labels",
    [
        (app.BOTH_FORMATS, ["Download as Markdown", "Download as JSON"]),
        ("Markdown", ["Download as Markdown"]),
        ("JSON", ["Download as JSON"]),
    ],
)
def test_export_choice(choice: str, labels: List[str]) -> None:
    at = open_sample(SAMPLES[0])
    at.selectbox(key=app.EXPORT_KEY).select(choice).run()
    assert [b.proto.label for b in at.get("download_button")] == labels


def test_upload_box_warns_about_private_emails() -> None:
    assert "Do not upload emails with private information" in html_of(new_app().run())


def test_language_switch_translates_the_page_and_the_report() -> None:
    at = open_sample(SAMPLES[0])
    english = html_of(at)
    at.radio(key=app.LANG_KEY).set_value("tl").run()
    assert not at.exception
    filipino = html_of(at)
    assert "What to do now" in english
    assert "What to do now" not in filipino
    assert "Mataas" in filipino
    assert flag_cards(at) == english.count("pc-title")
    assert_inert(filipino)


def test_redact_switch_changes_the_downloads(monkeypatch) -> None:
    leaked: List[bool] = []
    mail = (
        b'From: a@example.com\nTo: "Juana Halimbawa" <juana.sample@example.net>\n'
        b"Subject: For Juana Halimbawa\n\nDear Juana Halimbawa, hello."
    )
    report = analyze_bytes(mail)

    def capture(self: object, label: str, data: object, **kwargs: object) -> bool:
        leaked.append("Juana" in str(data))
        return False

    monkeypatch.setattr(DeltaGenerator, "download_button", capture)
    app.render_downloads(report, app.BOTH_FORMATS, False)
    app.render_downloads(report, app.BOTH_FORMATS, True)
    assert leaked == [True, True, False, False]


def test_redact_toggle_works_on_the_page() -> None:
    at = open_sample(SAMPLES[0])
    at.toggle(key=app.REDACT_KEY).set_value(True).run()
    assert not at.exception
    assert at.session_state[app.REDACT_KEY] is True
