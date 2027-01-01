"""Are the attached files risky? Names are compared with the file's first bytes, and attached web
pages are read as text. Nothing is ever opened or run."""

from __future__ import annotations

import base64
import binascii
import html
import re
from typing import Dict, FrozenSet, List, Set, Tuple
from urllib.parse import unquote

from ..models import CRITICAL_FLOOR, AttachmentInfo, Category, ParsedEmail, RedFlag, Severity
from ..textutil import clip, has_direction_override

PROGRAMS = frozenset(
    "exe scr com pif bat cmd msi js jse vbs vbe wsf wsh hta ps1 jar apk lnk iso img cpl reg "
    "dll app dmg pkg sh url appx msix vhd vhdx chm msc xll jnlp command".split()
)
ARCHIVES = frozenset("zip rar 7z gz tar tgz bz2 xz cab ace".split())
WEB_PAGES = frozenset("html htm shtml xhtml mht mhtml svg".split())
MACRO_FILES = frozenset("docm xlsm pptm dotm xltm xlam xlsb".split())
HARMLESS_LOOKING = frozenset(
    "pdf doc docx xls xlsx ppt pptx txt rtf csv jpg jpeg png gif bmp mp3 mp4".split()
)
# Content that runs or opens as a disc, whatever the file is called.
_PROGRAM_CONTENT = frozenset("exe elf macho lnk iso".split())
_PICTURES = frozenset("png jpg gif webp".split())
# What a file with this ending may contain without raising an eyebrow. Renamed pictures, old
# Office names on new files and web tables saved as .xls are everyday accidents.
_OLD_OFFICE = frozenset("ole ooxml zip html".split())
_NEW_OFFICE = frozenset("ooxml zip ole".split())
_EXPECTED: Dict[str, FrozenSet[str]] = {
    "pdf": frozenset(("pdf",)),
    **dict.fromkeys("jpg jpeg png gif webp bmp".split(), _PICTURES),
    **dict.fromkeys("doc xls ppt".split(), _OLD_OFFICE),
    **dict.fromkeys("docx xlsx pptx".split(), _NEW_OFFICE),
    **dict.fromkeys("mp3 mp4".split(), frozenset()),
}
_ENDING_OF_TYPE = {
    "application/pdf": "pdf",
    "image/jpeg": "jpg",
    "image/png": "png",
    "image/gif": "gif",
    "image/webp": "webp",
    "application/msword": "doc",
    "application/vnd.ms-excel": "xls",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "docx",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "xlsx",
    "text/plain": "txt",
}
_APP_PACKAGES = frozenset(("application/vnd.android.package-archive", "application/java-archive"))
_PROGRAM_TYPES = frozenset(
    ("application/x-msdownload", "application/x-dosexec", "application/x-msdos-program",
     "application/vnd.microsoft.portable-executable", "application/vnd.android.package-archive")
)  # fmt: skip

_RULES: Dict[str, Tuple[Severity, int, str, str, str, str]] = {
    # id: severity, points, title, explanation, why it matters, short reason
    "disguised_program": (
        Severity.HIGH, 35,
        "An attachment pretends to be a harmless file",
        "The name says it is a document or picture, but the file itself is a program, a script "
        "or a web page that runs code.",
        "A false name makes a harmful file look safe to open. Real senders have no reason to do "
        "this.",
        "Not the kind of file its name says, and it can run code",
    ),
    "html_smuggling": (
        Severity.HIGH, 35,
        "An attached web page secretly builds another file",
        "The page carries a scrambled file inside it and is written to save that file to your "
        "device.",
        "Scammers hide harmful files this way so that virus checks on email cannot see them.",
        "Web page that unpacks a hidden file",
    ),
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
    "file_type_mismatch": (
        Severity.LOW, 6,
        "An attachment is not the type of file its name says",
        "The name and the actual contents of the file do not match.",
        "This can be a simple mistake, but it is also a way to get a file past email checks.",
        "Contents do not match the file name",
    ),
}  # fmt: skip


def check_attachments(email: ParsedEmail) -> List[RedFlag]:
    hits: Dict[str, List[str]] = {}
    critical: Set[str] = set()
    for item in email.attachments:
        for rule_id, decisive in _inspect(item).items():
            item.reasons.append(_RULES[rule_id][5])
            item.reason_ids.append(rule_id)
            shown = clip(item.filename, 120)
            if rule_id in ("disguised_program", "file_type_mismatch"):
                shown += f" ({item.detected_mime})"
            hits.setdefault(rule_id, []).append(shown)
            if decisive:
                critical.add(rule_id)
    flags = []
    for rule_id, (severity, points, title, explanation, why, _) in _RULES.items():
        if rule_id in hits:
            flags.append(RedFlag(
                rule_id, Category.ATTACHMENTS, severity, title, explanation, why, points,
                hits[rule_id][:5],
                critical_floor=CRITICAL_FLOOR if rule_id in critical else None,
            ))  # fmt: skip
    return flags


def _inspect(item: AttachmentInfo) -> Dict[str, bool]:
    """Rule id -> is this decisive by itself?"""
    # Windows ignores trailing dots and spaces, so "file.exe. " is still a program.
    parts = [p.strip() for p in item.filename.lower().rstrip(". ").split(".")]
    ending = parts[-1] if len(parts) > 1 else ""
    kind = item.content_type.lower()
    actual = item.detected_type
    actual_mime = item.detected_mime.lower()
    risky = PROGRAMS | WEB_PAGES | MACRO_FILES | ARCHIVES
    found: Dict[str, bool] = {}

    script = _script_of(item.text_snippet) if item.text_snippet else ""
    is_program = actual in _PROGRAM_CONTENT or actual_mime in _APP_PACKAGES
    claimed = ending or _ENDING_OF_TYPE.get(kind, "")
    looks_harmless = claimed in HARMLESS_LOOKING or claimed in _EXPECTED
    # Text files open in a text editor and Office does not run page scripts, so code is only a
    # disguise behind the other names.
    runs_code = actual == "script" or (actual in ("html", "svg") and bool(script))
    code_in_disguise = runs_code and looks_harmless and claimed not in ("txt", "csv", "rtf")
    if actual == "html" and claimed in ("doc", "xls", "ppt"):
        code_in_disguise = False
    disguised = code_in_disguise or (
        is_program and ending not in PROGRAMS and (looks_harmless or claimed in ARCHIVES)
    )
    if disguised:
        found["disguised_program"] = True

    reversed_name = "\u202e" in item.filename or "\u202d" in item.filename
    fake_document = len(parts) > 2 and parts[-2] in HARMLESS_LOOKING and ending in risky
    if fake_document or has_direction_override(item.filename):
        # A zipped or saved-from-the-web document is often innocent: "report.docx.zip".
        found["double_extension"] = (
            reversed_name or is_program or runs_code or ending in PROGRAMS | MACRO_FILES
        )
    web_page = ending in WEB_PAGES or kind in ("text/html", "application/xhtml+xml")
    if ending in PROGRAMS or kind in _PROGRAM_TYPES or (is_program and not disguised):
        found["dangerous_attachment"] = True
    elif web_page or (actual in ("html", "svg") and not looks_harmless):
        if actual != "svg" or _is_active_svg(item.text_snippet, script):
            found["html_attachment"] = False
    elif ending in MACRO_FILES or "macroenabled" in kind or "macroenabled" in actual_mime:
        # .xlsb is an ordinary compact workbook unless it really holds macros.
        plain_xlsb = ending == "xlsb" and actual == "ooxml" and "macroenabled" not in actual_mime
        if not plain_xlsb:
            found["macro_attachment"] = True
    elif (
        ending in ARCHIVES
        or kind in ("application/zip", "application/x-zip-compressed")
        or (not ending and actual in ("zip", "rar", "7z", "gz"))
    ):
        found["archive_attachment"] = False
    if script and _is_smuggling(item.text_snippet, script):
        found["html_smuggling"] = True
    if actual and not disguised and actual not in _EXPECTED.get(claimed, frozenset((actual,))):
        found["file_type_mismatch"] = False
    return found


# --- attached web pages ----------------------------------------------------

MAX_DECODED = 400_000
_EVENT_CODE = re.compile(
    r"""\son[a-z]{3,20}\s{0,9}=\s{0,9}(?:"([^"]*)"|'([^']*)')""", re.IGNORECASE
)
_JS_LINK = re.compile(r"""=\s{0,9}["']?\s{0,9}javascript:([^"'>]{1,5000})""", re.IGNORECASE)
_JS_DATA = re.compile(
    r"data:(?:text|application)/(?:javascript|ecmascript|x-javascript|html)[^,\"'<>]{0,60};base64,"
    r"([A-Za-z0-9+/=]{16,})",
    re.IGNORECASE,
)
_SVG_ACTIVE = re.compile(
    r"<(?:foreignobject|iframe|embed|object|form|input|meta)[\s>]|"
    r"href\s{0,9}=\s{0,9}[\"']?\s{0,9}(?:https?:|//|data:text)",
    re.IGNORECASE,
)


def _script_of(page: str) -> str:
    """All code in a page: script blocks, event handlers, javascript: links, encoded scripts."""
    code: List[str] = []
    lower = page.lower()
    position = lower.find("<script")
    while position >= 0:
        start = lower.find(">", position) + 1
        if not start:
            break
        end = lower.find("</script", start)
        code.append(page[start : end if end >= 0 else len(page)])
        position = lower.find("<script", end) if end >= 0 else -1
    code += [a or b for a, b in _EVENT_CODE.findall(page)]
    code += _JS_LINK.findall(page)
    code += [_decoded(blob) for blob in _JS_DATA.findall(page)[:20]]
    if "<svg" in lower[:4096]:  # code in an SVG may be written with &#...; marks
        code = [html.unescape(part) for part in code]
    return "\n".join(part for part in code if part.strip())


def _is_active_svg(page: str, script: str) -> bool:
    return bool(script or _SVG_ACTIVE.search(page))


def _decoded(blob: str) -> str:
    try:
        data = base64.b64decode(blob[:MAX_DECODED] + "==")
    except (binascii.Error, ValueError):
        return ""
    return data.decode("latin-1")


# Smuggling takes three steps: decode a hidden file, build it in memory, hand it over.
_DECODES = re.compile(
    r"\batob\b|uint8array|fromcharcode|charcodeat|frombase64|cryptojs|\bunescape\b", re.IGNORECASE
)
_BUILDS = re.compile(
    r"\bnew\s{1,9}(?:\w{1,20}\s?(?:\.|\[[\"']))?(?:blob|file)\b|\bmssave(?:oropen)?blob\b",
    re.IGNORECASE,
)
_HANDS_OVER = re.compile(r"createobjecturl|\bmssave(?:oropen)?blob\b", re.IGNORECASE)
_DELIVERS = re.compile(
    r"\.\s{0,9}download\b|\[?[\"']download[\"']|\bmssave(?:oropen)?blob\b|\bsaveas\s{0,9}\(|"
    r"\bclick\b|\blocation\b|\bwindow\s{0,9}\.\s{0,9}open\b|dispatchevent",
    re.IGNORECASE,
)
_SCRIPTED_CLICK = re.compile(
    r"\bclick\s{0,9}[\"']?\]?\s{0,9}\(\s{0,9}\)|\blocation\b|dispatchevent", re.IGNORECASE
)
_LITERAL = re.compile(r"""(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{64,}(?=["'`\\\s]|$)""")
_NUMBERS = re.compile(r"(?:\b(?:0x[0-9a-f]{1,2}|\d{1,3})\s{0,3},\s{0,3}){40,}", re.IGNORECASE)
_LONG_RUN = re.compile(r"[A-Za-z0-9+/=_-]{500,}")
_MEDIA_PREFIX = re.compile(
    r"data:(?:image|font|audio|video|text/css|application/(?:x-)?font)[^,]{0,80},$", re.IGNORECASE
)
_ATOB_LITERAL = re.compile(
    r"""\batob\s{0,9}["']?\]?\s{0,9}\(\s{0,9}["'`]([A-Za-z0-9+/=]{8,})["'`]"""
)
_ATOB_NAME = re.compile(
    r"""\batob\s{0,9}["']?\]?\s{0,9}\(\s{0,9}([A-Za-z_$][\w$]{0,60})\s{0,9}\)"""
)
_TEXT_VALUE = re.compile(
    r"""(?<![\w$])([A-Za-z_$][\w$]{0,60})\s{0,9}=\s{0,9}["'`][A-Za-z0-9+/=]{16,}["'`]"""
)
_DATA_FILE = re.compile(
    r"data:(?:application/(?!(?:x-)?font|json|(?:x-)?javascript)[\w.+-]{1,80}|text/html)"
    r"[^,\"'<>]{0,60};base64,[A-Za-z0-9+/=]{200,}",
    re.IGNORECASE,
)
_ALPHABET = "abcdefghijklmnopqrstuvwxyz"
_SMALL_SCRIPT = 20_000
_NEARBY = 3_000


def _is_smuggling(page: str, script: str) -> bool:
    code = _plain_code(script)
    if _DATA_FILE.search(page) or _DATA_FILE.search(code):
        # An ordinary "download the data" link waits for the reader to click it.
        saves = re.search(r"\bdownload\b", page, re.IGNORECASE)
        if saves and _SCRIPTED_CLICK.search(code):
            return True
    if not (_BUILDS.search(code) and _DECODES.search(code) and _HANDS_OVER.search(code)):
        return False
    if not _has_hidden_file(page, code):
        return False
    # Large script libraries contain all of these words far apart. Smugglers use them together.
    short = _NUMBERS.sub(" ", _LITERAL.sub("", code))
    if len(short) <= _SMALL_SCRIPT:
        return bool(_DELIVERS.search(short))
    for count, match in enumerate(_BUILDS.finditer(short)):
        near = short[max(0, match.start() - _NEARBY) : match.end() + _NEARBY]
        if all(step.search(near) for step in (_DECODES, _HANDS_OVER, _DELIVERS)):
            return True
        if count >= 200:
            break
    return False


def _plain_code(script: str) -> str:
    """Undo one layer of the usual tricks: "at"+"ob", \\x61, unescape("%61"), atob("...")."""
    code = re.sub(
        r"\\x([0-9a-fA-F]{2})|\\u00([0-9a-fA-F]{2})",
        lambda m: chr(int(m.group(1) or m.group(2), 16)),
        script,
    )
    code = re.sub(r"""(?:"\s{0,9}\+\s{0,9}"|'\s{0,9}\+\s{0,9}')""", "", code)
    extra = [_decoded(blob) for blob in _ATOB_LITERAL.findall(code)[:20]]
    if re.search(r"\b(?:unescape|decodeuri(?:component)?)\b", code, re.IGNORECASE):
        extra.append(unquote(code[:MAX_DECODED], "latin-1"))
    return "\n".join([code] + extra)


def _has_hidden_file(page: str, code: str) -> bool:
    if _ATOB_LITERAL.search(code) or _NUMBERS.search(code):
        return True
    if set(_ATOB_NAME.findall(code)) & set(_TEXT_VALUE.findall(code)):
        return True
    for match in _LITERAL.finditer(code):
        before = code[max(0, match.start() - 120) : match.start()]
        if _ALPHABET not in match.group().lower() and not _MEDIA_PREFIX.search(before):
            return True
    # The file may also sit in the page itself, where the script picks it up.
    joined = re.sub(r"\r?\n[ \t]{0,20}", "", page)
    return any(
        not _MEDIA_PREFIX.search(joined[max(0, match.start() - 120) : match.start()])
        for match in _LONG_RUN.finditer(joined)
    )
