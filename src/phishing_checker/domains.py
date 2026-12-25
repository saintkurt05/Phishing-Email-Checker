"""Domain knowledge: which domains brands really use, and how fakes imitate them."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import FrozenSet, List, Optional, Tuple

_SECOND_LEVEL = {"com", "co", "gov", "edu", "org", "net", "ac", "mil", "ngo", "or", "ne"}

FREE_MAIL = frozenset(
    "gmail.com yahoo.com yahoo.com.ph ymail.com outlook.com hotmail.com live.com icloud.com "
    "aol.com proton.me protonmail.com gmx.com mail.com yandex.com zoho.com".split()
)

SHORTENERS = frozenset(
    "bit.ly bitly.com tinyurl.com t.co goo.gl is.gd v.gd cutt.ly rb.gy ow.ly buff.ly t.ly "
    "shorturl.at s.id tiny.cc rebrand.ly lnkd.in tiny.one shorte.st".split()
)

# Cheap or often abused endings. .invalid and .test are reserved and can never be a real site.
SUSPICIOUS_TLDS = frozenset(
    "xyz top click link zip mov tk ml ga cf gq buzz icu rest cam quest sbs cfd cyou monster "
    "loan win bid stream download review country party science work kim invalid test".split()
)

# Words scammers glue onto a brand name ("gcash-verify", "maya promo").
HINT_WORDS = frozenset(
    "account accounts access advisory alert alerts app auth bank banking bonus care cashback "
    "center claim client confirm courier customer customs delivery desk express help helpdesk "
    "id info kyc login mail member mobile my notice notification notifications official online "
    "parcel pay payment payments ph phil philippines portal prize promo promos promotion raffle "
    "redelivery refund reward rewards safe secure security service services shipment shipping "
    "signin sms support team track tracking unlock update updates upgrade user validate "
    "validation verification verify verified voucher wallet web win".split()
)

_COMMON_WORDS = frozenset("cash papal shoppe shopper goggle".split())


@dataclass(frozen=True)
class Brand:
    label: str
    keywords: Tuple[str, ...]
    domains: FrozenSet[str]
    # distinctive: the name is unlikely to appear by accident, so any use counts
    # acronym: counts as a whole word ("bdo"); otherwise needs a hint word ("maya promo")
    kind: str = "distinctive"
    worldwide: bool = False  # also uses country domains such as google.co.uk


def _brand(
    label: str, keywords: str, domains: str, kind: str = "distinctive", worldwide: bool = False
) -> Brand:
    return Brand(label, tuple(keywords.split()), frozenset(domains.split()), kind, worldwide)


BRANDS: Tuple[Brand, ...] = (
    _brand("GCash", "gcash", "gcash.com mynt.xyz"),
    _brand("Maya", "paymaya", "maya.ph paymaya.com mayabank.ph"),
    _brand("Maya", "maya", "maya.ph paymaya.com mayabank.ph", "word"),
    _brand("BDO", "bdo", "bdo.com.ph", "acronym"),
    _brand("BPI", "bpi", "bpi.com.ph", "acronym"),
    _brand("Landbank", "landbank", "landbank.com lbpiaccess.com"),
    _brand("Metrobank", "metrobank", "metrobank.com.ph metrobankcard.com metrobankonline.co.uk"),
    _brand("UnionBank", "unionbank", "unionbankph.com unionbank.com.ph unionbank.com"),
    _brand("Security Bank", "securitybank", "securitybank.com securitybank.com.ph"),
    _brand("RCBC", "rcbc", "rcbc.com", "acronym"),
    _brand("PNB", "pnb", "pnb.com.ph", "word"),
    _brand("LBC Express", "lbc", "lbcexpress.com", "word"),
    _brand("J&T Express", "jtexpress jntexpress", "jtexpress.ph jtexpress.com"),
    _brand("Ninja Van", "ninjavan", "ninjavan.co"),
    _brand("PHLPost", "phlpost", "phlpost.gov.ph"),
    _brand("PhilHealth", "philhealth", "philhealth.gov.ph"),
    _brand("Pag-IBIG", "pagibig", "pagibigfund.gov.ph"),
    _brand("SSS", "sss", "sss.gov.ph", "word"),
    _brand("BIR", "bir", "bir.gov.ph", "word"),
    _brand("Meralco", "meralco", "meralco.com.ph"),
    _brand("Lazada", "lazada", "lazada.com lazada.com.ph", worldwide=True),
    _brand("Shopee", "shopee", "shopee.ph shopee.com", worldwide=True),
    _brand("PayPal", "paypal", "paypal.com paypal.me", worldwide=True),
    _brand("Netflix", "netflix", "netflix.com"),
    _brand("Facebook", "facebook", "facebook.com facebookmail.com"),
    _brand("Microsoft", "microsoft", "microsoft.com microsoftonline.com microsoft365.com"),
    _brand("Google", "google", "google.com googlemail.com", "word", True),
    _brand("Apple", "apple", "apple.com icloud.com", "word", True),
    _brand("Amazon", "amazon", "amazon.com amazonses.com amazonaws.com", "word", True),
)

# Names as people write them in a sender name, mapped to the joined keyword.
_SPOKEN = (
    (re.compile(r"\bg[ -]cash\b"), "gcash"),
    (re.compile(r"\bpay[ -]maya\b"), "paymaya"),
    (re.compile(r"\bland[ -]bank\b"), "landbank"),
    (re.compile(r"\bunion[ -]bank\b"), "unionbank"),
    (re.compile(r"\bsecurity bank\b"), "securitybank"),
    (re.compile(r"\bj ?& ?t( express)?\b"), "jtexpress"),
    (re.compile(r"\bninja van\b"), "ninjavan"),
    (re.compile(r"\bpag-ibig\b"), "pagibig"),
    (re.compile(r"\bphil ?post\b"), "phlpost"),
)


def normalize_host(host: str) -> str:
    return host.strip().strip(".").lower()


def registrable_domain(host: str) -> str:
    """The part someone had to register: mail.bdo.com.ph -> bdo.com.ph (small heuristic)."""
    labels = normalize_host(host).split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def same_organization(a: str, b: str) -> bool:
    return registrable_domain(a) == registrable_domain(b)


def top_level(host: str) -> str:
    return normalize_host(host).rsplit(".", 1)[-1]


def is_official(host: str, brand: Brand) -> bool:
    domain = registrable_domain(host)
    if domain in brand.domains:
        return True
    if brand.worldwide:
        first, _, ending = domain.partition(".")
        country = len(top_level(domain)) == 2 and top_level(domain) not in SUSPICIOUS_TLDS
        return first in brand.keywords and country and bool(ending)
    return False


def is_known_official(host: str) -> bool:
    return any(is_official(host, brand) for brand in BRANDS)


_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"})


def _undisguise(token: str) -> str:
    return token.translate(_LEET).replace("rn", "m").replace("vv", "w")


def _within_one_edit(a: str, b: str) -> bool:
    """True for one inserted, dropped, changed or swapped letter."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    if len(a) == len(b):
        swapped = a[i + 2 :] == b[i + 2 :] and a[i : i + 2] == b[i : i + 2][::-1]
        return a[i + 1 :] == b[i + 1 :] or swapped
    longer, shorter = (a, b) if len(a) > len(b) else (b, a)
    return longer[i + 1 :] == shorter[i:]


def _made_of_hints(text: str) -> bool:
    if not text:
        return True
    return any(text.startswith(w) and _made_of_hints(text[len(w) :]) for w in HINT_WORDS)


def _uses_word(token: str, keyword: str) -> bool:
    """bdo, bdoonline, mybdo - but not words that merely contain the letters."""
    if token == keyword:
        return True
    if token.startswith(keyword) and _made_of_hints(token[len(keyword) :]):
        return True
    return token.endswith(keyword) and _made_of_hints(token[: -len(keyword)])


def _domain_tokens(host: str) -> List[str]:
    labels = normalize_host(host).split(".")
    suffix = 2 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL else 1
    return [t for label in labels[:-suffix] for t in re.split(r"[-_]", label) if t][:20]


def _imitates(tokens: List[str], brand: Brand) -> bool:
    joined = "".join(tokens)
    for keyword in brand.keywords:
        for token in tokens:
            plain = _undisguise(token)
            if brand.kind == "distinctive":
                if keyword in token or keyword in plain:
                    return True
                if (
                    len(token) >= 5
                    and len(token) >= min(len(keyword), 6) - (len(keyword) > 5)
                    and token not in _COMMON_WORDS
                    and _within_one_edit(token, keyword)
                ):
                    return True
            elif _uses_word(token, keyword) or _uses_word(plain, keyword):
                others = [t for t in tokens if t != token]
                glued = token != keyword
                if brand.kind == "acronym" or glued or any(t in HINT_WORDS for t in others):
                    return True
        if brand.kind == "distinctive" and len(tokens) > 1 and keyword in joined:
            return True  # g-cash
    return False


def find_imitated_brand(host: str) -> Optional[Brand]:
    """The brand this domain pretends to be, or None if it is official or unrelated."""
    host = normalize_host(host)[:253]
    if "." not in host or is_known_official(host):
        return None
    tokens = _domain_tokens(host)
    return next((b for b in BRANDS if _imitates(tokens, b)), None)


def find_brand_in_name(name: str, sender_domain: str = "") -> Optional[Brand]:
    """The brand a sender name claims. Cautious with names people have, such as Maya."""
    text = name.lower()
    for pattern, joined in _SPOKEN:
        text = pattern.sub(joined, text)
    # Ignore any email address written inside the name; that has its own check.
    text = re.sub(r"\S+@\S+", " ", text)
    tokens = re.findall(r"[a-z0-9]+", text)[:40]
    plain = [_undisguise(t) for t in tokens]
    for brand in BRANDS:
        for keyword in brand.keywords:
            if keyword not in tokens and keyword not in plain:
                continue
            if brand.kind != "word":
                return brand
            if any(t in HINT_WORDS for t in tokens if t != keyword):
                return brand
            if len(tokens) == 1 and registrable_domain(sender_domain) not in FREE_MAIL:
                return brand
    return None
