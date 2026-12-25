"""Are the attached files of a risky type? Files are judged by name and type, never opened."""

from __future__ import annotations

from typing import Dict, List, Tuple

from ..models import AttachmentInfo, Category, ParsedEmail, RedFlag, Severity
from ..textutil import clip, has_direction_override

PROGRAMS = frozenset(
    "exe scr com pif bat cmd msi js jse vbs vbe wsf wsh hta ps1 jar apk lnk iso img cpl reg "
    "dll app dmg pkg sh url appx msix".split()
)
ARCHIVES = frozenset("zip rar 7z gz tar tgz bz2 xz cab ace".split())
WEB_PAGES = frozenset("html htm shtml xhtml mht mhtml svg".split())
MACRO_FILES = frozenset("docm xlsm pptm dotm xltm xlam xlsb".split())
HARMLESS_LOOKING = frozenset(
    "pdf doc docx xls xlsx ppt pptx txt rtf csv jpg jpeg png gif bmp mp3 mp4".split()
)
_PROGRAM_TYPES = frozenset(
    ("application/x-msdownload", "application/x-dosexec", "application/x-msdos-program",
     "application/vnd.microsoft.portable-executable", "application/vnd.android.package-archive")
)  # fmt: skip

_RULES: Dict[str, Tuple[Severity, int, str, str, str, str]] = {
    # id: severity, points, title, explanation, why it matters, short reason
    "double_extension": (
        Severity.HIGH, 35,
        "An attachment hides what kind of file it is",
        "The file name is built to look like a document or picture, but the real type is "
        "something else.",
        "Many computers hide the last part of a file name, so a program called waybill.pdf.exe "
        "appears as waybill.pdf.",
        "Name disguises the real file type",
    ),
    "dangerous_attachment": (
        Severity.HIGH, 35,
        "An attachment can run a program on your device",
        "The attached file is a program or script, not a document.",
        "Opening it can install software that steals passwords or locks your files. Real "
        "companies do not email programs to customers.",
        "Can run a program",
    ),
    "html_attachment": (
        Severity.HIGH, 25,
        "An attachment is a web page",
        "The attached file opens in your browser like a website.",
        "Scammers attach fake login pages because an attached page has no web address for you or "
        "your email provider to check.",
        "Opens as a web page, a common way to fake a login",
    ),
    "macro_attachment": (
        Severity.HIGH, 20,
        "An attachment is an Office file that can contain code",
        "This type of Office file can run small programs called macros.",
        "Scammers ask you to click Enable Content, which lets the hidden code run.",
        "Office file that can run code",
    ),
    "archive_attachment": (
        Severity.MEDIUM, 12,
        "An attachment is a compressed file",
        "The attached file is a package, so you cannot see what is inside before opening it.",
        "Scammers pack harmful files this way to get past virus checks.",
        "Compressed file, contents not visible",
    ),
}  # fmt: skip


def check_attachments(email: ParsedEmail) -> List[RedFlag]:
    hits: Dict[str, List[str]] = {}
    for item in email.attachments:
        for rule_id in _inspect(item):
            item.reasons.append(_RULES[rule_id][5])
            hits.setdefault(rule_id, []).append(clip(item.filename, 120))
    flags = []
    for rule_id, (severity, points, title, explanation, why, _) in _RULES.items():
        if rule_id in hits:
            flags.append(RedFlag(
                rule_id, Category.ATTACHMENTS, severity, title, explanation, why, points,
                hits[rule_id][:5],
            ))  # fmt: skip
    return flags


def _inspect(item: AttachmentInfo) -> List[str]:
    # Windows ignores trailing dots and spaces, so "file.exe. " is still a program.
    parts = [p.strip() for p in item.filename.lower().rstrip(". ").split(".")]
    ending = parts[-1] if len(parts) > 1 else ""
    kind = item.content_type.lower()
    risky = PROGRAMS | WEB_PAGES | MACRO_FILES | ARCHIVES
    found: List[str] = []

    fake_document = len(parts) > 2 and parts[-2] in HARMLESS_LOOKING and ending in risky
    if fake_document or has_direction_override(item.filename):
        found.append("double_extension")
    if ending in PROGRAMS or kind in _PROGRAM_TYPES:
        found.append("dangerous_attachment")
    elif ending in WEB_PAGES or kind in ("text/html", "application/xhtml+xml"):
        found.append("html_attachment")
    elif ending in MACRO_FILES or "macroenabled" in kind:
        found.append("macro_attachment")
    elif ending in ARCHIVES or kind in ("application/zip", "application/x-zip-compressed"):
        found.append("archive_attachment")
    return found
