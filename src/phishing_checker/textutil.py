"""Small text helpers that keep hostile email content harmless when displayed."""

from __future__ import annotations

import re

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_INVISIBLE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
_URL = re.compile(r"\b(?:https?|ftp)://[^\s<>\"']+", re.IGNORECASE)


def strip_controls(value: str) -> str:
    """Drop control characters (including terminal escape codes); keep tabs and newlines."""
    return _CONTROL.sub("", value.replace("\r\n", "\n").replace("\r", "\n"))


def one_line(value: str) -> str:
    return " ".join(strip_controls(value).split())


def reveal_invisible(value: str) -> str:
    """Show direction-changing and zero-width characters instead of letting them act."""
    return _INVISIBLE.sub(lambda m: "[U+%04X]" % ord(m.group()), value)


def has_direction_override(value: str) -> bool:
    return bool(re.search(r"[\u202a-\u202e\u2066-\u2069]", value))


def clip(value: str, limit: int = 160) -> str:
    text = reveal_invisible(one_line(value))
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


def defang(url: str) -> str:
    """Make a URL readable but not clickable: http://bad.site/x -> hxxp://bad[.]site/x"""
    text = reveal_invisible(one_line(url))
    match = re.match(r"(?i)^([a-z][a-z0-9+.-]*://)?([^/?#]*)(.*)$", text)
    if not match:
        return text.replace(".", "[.]")
    scheme, host, rest = match.group(1) or "", match.group(2), match.group(3)
    scheme = re.sub(r"(?i)^http", "hxxp", scheme)
    # A second URL can hide in the path or query (redirects), so break those too.
    rest = re.sub(r"(?i)http(s?)://", r"hxxp\1://", rest)
    return scheme + host.replace(".", "[.]") + rest


def defang_text(value: str) -> str:
    """Defang every URL found inside a longer piece of text."""
    return _URL.sub(lambda m: defang(m.group()), value)


def evidence(value: str, limit: int = 160) -> str:
    return clip(defang_text(one_line(value)), limit)
