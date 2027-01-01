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
    find_brand_in_name,
    find_imitated_brand,
    is_known_official,
    is_official,
    normalize_host,
    registrable_domain,
    same_organization,
    top_level,
)
from ..models import CRITICAL_FLOOR, Category, LinkInfo, ParsedEmail, RedFlag, Severity
from ..parser import DANGEROUS_SCHEMES
from ..textutil import clip, defang, evidence
from .content import check_content

_SHOWN_DOMAIN = re.compile(
    r"(?<![@\w.-])(?P<prefix>https?://|www\.)?(?P<host>(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]+)(?![@\w-])",
    re.IGNORECASE,
)
# Without http:// or www., only treat text as a web address if the ending is a familiar one,
# so that "invoice.pdf" or "Node.js" is not mistaken for a site.
_FAMILIAR_ENDINGS = frozenset("com org net ph gov edu io co info biz me app example".split()) | (
    SUSPICIOUS_TLDS - {"zip", "mov"}
)

# Free services where anyone can put up a page or form in minutes, under a respected name.
_FREE_HOSTS = frozenset(
    "forms.gle sites.google.com firebasestorage.googleapis.com pages.dev workers.dev r2.dev "
    "vercel.app netlify.app web.app firebaseapp.com github.io glitch.me herokuapp.com "
    "onrender.com surge.sh weebly.com wixsite.com blogspot.com webflow.io jotform.com tally.so "
    "forms.office.com ngrok.io ngrok-free.app trycloudflare.com".split()
)
_FORMS_PATH = re.compile(r"^/(?:[^?#]{0,60}/)?forms(?:/|$)", re.IGNORECASE)
# How much each kind of wording says about the purpose of a link. Two are needed: a survey that
# closes today or a class fee on a form is normal, a form that asks to verify an account is not.
_WORDING = {
    "credential_request": 2,
    "credential_form": 2,
    "threat_language": 1,
    "payment_request": 1,
    "reward_bait": 1,
    "urgency_language": 1,
    "generic_greeting": 0,
    "html_form": 0,
}
# "javascript:void(0)" and the like do nothing. Real newsletters contain them as dead links.
_EMPTY_SCRIPT = re.compile(
    r"(?i)^javascript:(?:%20| )?(?:void(?:\(0?\)|(?:%20| )0)|(?:return(?:%20| ))?false)?;?$"
)
_CODE_SCHEMES = re.compile(
    r"(?i)^(?:javascript:|vbscript:|data:(?:text/html|text/javascript|application/xhtml\+xml|"
    r"application/javascript|image/svg\+xml))"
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
        "The text of the link names one website, but clicking it would take you to a different "
        "one.",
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
    "qr_code_link": _Rule(
        Severity.MEDIUM, 10,
        "A QR code in a picture holds a web link",
        "An image in this email contains a QR code that opens a website when scanned.",
        "Scammers use QR codes because you cannot read the address first, and scanning moves you "
        "to your phone, away from your email's protection.",
    ),
    "abused_hosting": _Rule(
        Severity.MEDIUM, 12,
        "A link goes to a free page or form that anyone can make",
        "The email asks for private details, money or quick action, or uses a company's name. But "
        "the link opens a page on a free service, not the company's own website.",
        "Scammers use these services because the address looks respectable and costs nothing. "
        "Banks and e-wallets do not collect details on free forms.",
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
    strong: bool = False  # the message around the link makes it worse
    mild: bool = True  # every link here has an innocent explanation
    critical: bool = False


def check_links(email: ParsedEmail) -> List[RedFlag]:
    hits: Dict[str, _Hits] = {}
    wording: Optional[int] = None
    for link in email.links:
        found = _inspect(link)
        hosted = _is_free_host(link)
        if wording is None and (hosted or link.source == "qr"):
            wording = _wording_weight(email)
        weight = wording or 0
        if hosted and max(weight, _brand_weight(link)) >= 2:
            found["abused_hosting"] = "Free page or form that anyone can make"
        if link.source == "qr":
            found["qr_code_link"] = "Hidden inside a QR code in a picture"
        for rule_id, reason in found.items():
            link.reasons.append(reason)
            link.reason_ids.append(rule_id)
            hit = hits.setdefault(rule_id, _Hits())
            hit.items.append(_shown(link))
            if rule_id == "dangerous_scheme" and _CODE_SCHEMES.match(link.url):
                hit.critical = True
            if rule_id in ("abused_hosting", "qr_code_link"):
                expected = _is_expected_site(link, email)
                hit.mild = hit.mild and expected
                hit.strong = hit.strong or (weight >= 2 and not expected)
    return [_to_flag(rule_id, hits[rule_id]) for rule_id in _RULES if rule_id in hits]


def _shown(link: LinkInfo) -> str:
    url = clip(defang(link.url), 120)
    if link.source == "qr":
        return f"Found inside QR code image {evidence(link.found_in, 80)}: {url}"
    if link.text:
        label = f'"{clip(link.text, 60)}" ->'
        return f"{evidence(label, 80)} {url}"
    return url


def _to_flag(rule_id: str, hit: _Hits) -> RedFlag:
    rule = _RULES[rule_id]
    severity, points = rule.severity, rule.points
    if rule_id == "qr_code_link" and hit.mild:
        severity, points = Severity.LOW, 3
    elif hit.strong:
        severity, points = Severity.HIGH, 20
    shown = hit.items[:5]
    if len(hit.items) > 5:
        shown.append(f"and {len(hit.items) - 5} more")
    return RedFlag(
        rule_id, Category.LINKS, severity, rule.title, rule.explanation, rule.why, points, shown,
        critical_floor=CRITICAL_FLOOR if hit.critical else None,
    )  # fmt: skip


def _is_free_host(link: LinkInfo) -> bool:
    host = link.domain
    if any(host == free or host.endswith("." + free) for free in _FREE_HOSTS):
        return True
    return host == "docs.google.com" and bool(_FORMS_PATH.match(_path(link.url)))


def _wording_weight(email: ParsedEmail) -> int:
    """How strongly the message pushes for private details. 2 or more is suspicious."""
    weight = 0
    for flag in check_content(email):
        usual = {Severity.HIGH: 2, Severity.MEDIUM: 1, Severity.LOW: 0}[flag.severity]
        weight += _WORDING.get(flag.id, usual)
    sender = email.sender
    brand = find_brand_in_name(sender.display_name[:200], sender.domain)
    if brand and not is_official(sender.domain, brand):
        weight += 2
    return weight


def _brand_weight(link: LinkInfo) -> int:
    """A company name in the address of a free page is a claim to be that company."""
    words = re.sub(r"[^A-Za-z0-9]+", " ", _path(link.url)[:200])
    return 2 if find_imitated_brand(link.domain) or find_brand_in_name(words) else 0


def _is_expected_site(link: LinkInfo, email: ParsedEmail) -> bool:
    return bool(link.domain) and (
        same_organization(link.domain, email.sender.domain)
        or (is_known_official(link.domain) and not _is_free_host(link))
    )


def _path(url: str) -> str:
    try:
        return urlsplit(url).path
    except ValueError:
        return ""


def _inspect(link: LinkInfo) -> Dict[str, str]:
    """Rule id -> short reason shown beside the link."""
    scheme = link.url.partition(":")[0].lower()
    if _EMPTY_SCRIPT.match(link.url):
        return {}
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
