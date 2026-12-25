"""Where do the links really go? Links are only read as text and never opened."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from urllib.parse import urlsplit

from ..domains import (
    SHORTENERS,
    SUSPICIOUS_TLDS,
    find_imitated_brand,
    is_known_official,
    normalize_host,
    registrable_domain,
    same_organization,
    top_level,
)
from ..models import Category, LinkInfo, ParsedEmail, RedFlag, Severity
from ..parser import DANGEROUS_SCHEMES
from ..textutil import clip, defang, evidence

_SHOWN_DOMAIN = re.compile(
    r"(?<![@\w.-])(?P<prefix>https?://|www\.)?(?P<host>(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]+)(?![@\w-])",
    re.IGNORECASE,
)
# Without http:// or www., only treat text as a web address if the ending is a familiar one,
# so that "invoice.pdf" or "Node.js" is not mistaken for a site.
_FAMILIAR_ENDINGS = frozenset("com org net ph gov edu io co info biz me app example".split()) | (
    SUSPICIOUS_TLDS - {"zip", "mov"}
)


@dataclass(frozen=True)
class _Rule:
    severity: Severity
    points: int
    title: str
    explanation: str
    why: str


_RULES: Dict[str, _Rule] = {
    "link_text_mismatch": _Rule(
        Severity.HIGH, 20,
        "A link shows one address but opens another",
        "The text of the link names one website, but clicking it would take you to a different one.",
        "This is a classic disguise. You read a trusted address, and the click goes elsewhere.",
    ),
    "lookalike_domain": _Rule(
        Severity.HIGH, 20,
        "A link imitates a known company's website",
        "The link uses a company's name or a close misspelling, but it is not on our list of "
        "that company's websites.",
        "Fake login pages usually sit on addresses that look right at a glance.",
    ),
    "ip_url": _Rule(
        Severity.HIGH, 20,
        "A link goes to a bare number instead of a website name",
        "The link points to a numeric internet address rather than a normal name.",
        "Real companies use their own names in links. Bare numbers often mean a temporary or "
        "hacked server.",
    ),
    "dangerous_scheme": _Rule(
        Severity.HIGH, 20,
        "A link tries to run code or open hidden content",
        "This link does not lead to a website. It contains instructions or content of its own.",
        "Such links can show a fake page or run a script without visiting a site you could check.",
    ),
    "userinfo_url": _Rule(
        Severity.HIGH, 20,
        "A link hides its real destination after an @ sign",
        "Everything before the @ in this link is decoration. The real site comes after it.",
        "A link such as bank.com@other.site looks like the bank but opens the other site.",
    ),
    "punycode_url": _Rule(
        Severity.MEDIUM, 15,
        "A link uses special letters that can imitate normal ones",
        "The website name contains letters from another alphabet or accented letters.",
        "Some foreign letters look identical to ours, so a fake name can look perfect.",
    ),
    "suspicious_tld": _Rule(
        Severity.MEDIUM, 8,
        "A link uses a web ending often seen in scams",
        "The website name ends in something other than the usual .com or .ph, and that ending is "
        "often abused or can never be a real public site.",
        "Some endings are very cheap to register, so scammers buy them in bulk and discard them.",
    ),
    "url_shortener": _Rule(
        Severity.MEDIUM, 8,
        "A shortened link hides where it goes",
        "The link uses a shortening service, so you cannot see the real destination.",
        "Banks and e-wallets have no reason to hide their own address from you.",
    ),
    "insecure_http": _Rule(
        Severity.LOW, 4,
        "A link is not encrypted",
        "The link starts with http:// instead of https://.",
        "Anything typed on such a page can be read on the way. Real login pages always use https.",
    ),
}  # fmt: skip


@dataclass
class _Hits:
    items: List[str] = field(default_factory=list)


def check_links(email: ParsedEmail) -> List[RedFlag]:
    hits: Dict[str, _Hits] = {}
    for link in email.links:
        for rule_id, reason in _inspect(link).items():
            link.reasons.append(reason)
            shown = f'"{clip(link.text, 60)}" -> ' if link.text else ""
            hits.setdefault(rule_id, _Hits()).items.append(
                evidence(shown, 80) + (" " if shown else "") + clip(defang(link.url), 120)
            )
    return [_to_flag(rule_id, hits[rule_id].items) for rule_id in _RULES if rule_id in hits]


def _to_flag(rule_id: str, items: List[str]) -> RedFlag:
    rule = _RULES[rule_id]
    shown = items[:5]
    if len(items) > 5:
        shown.append(f"and {len(items) - 5} more")
    return RedFlag(
        rule_id, Category.LINKS, rule.severity, rule.title, rule.explanation, rule.why,
        rule.points, shown,
    )  # fmt: skip


def _inspect(link: LinkInfo) -> Dict[str, str]:
    """Rule id -> short reason shown beside the link."""
    scheme = link.url.partition(":")[0].lower()
    if scheme in DANGEROUS_SCHEMES:
        return {"dangerous_scheme": "Contains code or hidden content instead of a website"}

    found: Dict[str, str] = {}
    host = link.domain
    shown = _shown_domain(link.text)
    if shown and host and not same_organization(shown, host):
        found["link_text_mismatch"] = f"Shows {clip(shown, 60)} but opens {clip(host, 60)}"
    if _has_userinfo(link.url):
        found["userinfo_url"] = "Hides the real site after an @ sign"
    if _is_ip(host):
        found["ip_url"] = "Goes to a bare number, not a website name"
    else:
        brand = find_imitated_brand(host)
        if brand:
            found["lookalike_domain"] = f"Imitates {brand.label}"
        if "xn--" in host or not host.isascii():
            found["punycode_url"] = "Uses special letters that can imitate normal ones"
        if top_level(host) in SUSPICIOUS_TLDS and not is_known_official(host):
            ending = top_level(host)
            reserved = ending in ("invalid", "test")
            note = "which is never a real public site" if reserved else "often seen in scams"
            found["suspicious_tld"] = f"Ends in .{ending}, {note}"
        if host in SHORTENERS or registrable_domain(host) in SHORTENERS:
            found["url_shortener"] = "Shortened, so the real destination is hidden"
    if scheme == "http":
        found["insecure_http"] = "Not encrypted (http)"
    return found


def _shown_domain(text: str) -> Optional[str]:
    """The website a link's visible text claims to lead to, if it names one."""
    for match in _SHOWN_DOMAIN.finditer(text[:500]):
        host = normalize_host(match.group("host"))
        if match.group("prefix") or top_level(host) in _FAMILIAR_ENDINGS:
            return host
    return None


def _has_userinfo(url: str) -> bool:
    try:
        return "@" in urlsplit(url).netloc
    except ValueError:
        return False


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        # Browsers also accept 3232235777 or 0xC0.0xA8.1.1 as numeric addresses.
        return bool(re.match(r"^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$", host))
