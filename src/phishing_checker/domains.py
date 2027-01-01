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

# One letter away from a brand, but ordinary words or other real companies.
_COMMON_WORDS = frozenset(
    "cash papal shoppe shopper goggle ecash zcash bcash dcash paypay sandbank".split()
)

# Brands named after everyday words get their own short lists. "Smart Rewards" is the telecom,
# "Smart Home Weekly" is not. One of these must stand right beside the name.
_TELCO_HINTS = frozenset(
    "advisory billing bills bill care claim communications customer ebill helpdesk hotline "
    "notice postpaid prepaid promo promos raffle refund reward rewards sim simreg subscriber "
    "support telecom telecoms unlock validation verification verify verified voucher".split()
)
_SMART_HINTS = _TELCO_HINTS - {"bill", "care"} | {"padala", "signature"}
_GLOBE_HINTS = _TELCO_HINTS | {"load", "one"}
# "Grab your voucher" and "Grab promos now" are plain English, so those words are left out.
_GRAB_HINTS = frozenset(
    "care customer driver helpdesk pay philippines refund reward rewards support unlimited "
    "validation verification verify verified wallet".split()
)
_MAYA_HINTS = HINT_WORDS - frozenset("express id info my phil user win web".split())


@dataclass(frozen=True)
class Brand:
    label: str
    keywords: Tuple[str, ...]
    domains: FrozenSet[str]
    # distinctive: the name is unlikely to appear by accident, so any use counts
    # acronym: counts as a whole word ("bdo")
    # word: needs a hint word somewhere ("lbc parcel")
    # everyday: an ordinary word or first name, needs one of its own hints right beside it
    kind: str = "distinctive"
    worldwide: bool = False  # also uses country domains such as google.co.uk
    hints: FrozenSet[str] = HINT_WORDS


def _brand(
    label: str,
    keywords: str,
    domains: str,
    kind: str = "distinctive",
    worldwide: bool = False,
    hints: FrozenSet[str] = HINT_WORDS,
) -> Brand:
    names = tuple(keywords.split())
    return Brand(label, names, frozenset(domains.split()), kind, worldwide, hints)


_MAYA_DOMAINS = "maya.ph paymaya.com mayabank.ph"
_SMART_DOMAINS = "smart.com.ph pldt.com pldt.com.ph pldthome.com pldtenterprise.com"
_GRAB_DOMAINS = "grab.com grabtaxi.com"
# The last three belong to the accounting firm of the same name.
_BDO_DOMAINS = "bdo.com.ph bdounibank.com.sg bdo.global bdo.ca bdo.com.au"

BRANDS: Tuple[Brand, ...] = (
    _brand("GCash", "gcash", "gcash.com mynt.xyz"),
    _brand("Maya", "paymaya", _MAYA_DOMAINS),
    _brand("Maya", "mayabank", _MAYA_DOMAINS, "acronym"),
    _brand("Maya", "maya", _MAYA_DOMAINS, "everyday", hints=_MAYA_HINTS),
    _brand("BDO", "bdo", _BDO_DOMAINS, "acronym"),
    _brand("BPI", "bpi", "bpi.com.ph", "acronym"),
    _brand("Landbank", "landbank", "landbank.com lbpiaccess.com"),
    _brand("Metrobank", "metrobank", "metrobank.com.ph metrobankcard.com metrobankonline.co.uk"),
    _brand("UnionBank", "unionbank", "unionbankph.com unionbank.com.ph unionbank.com"),
    _brand("Security Bank", "securitybank", "securitybank.com securitybank.com.ph"),
    _brand("GoTyme", "gotyme gotimebank", "gotyme.com.ph", "acronym"),
    _brand("RCBC", "rcbc", "rcbc.com", "acronym"),
    _brand("PNB", "pnb", "pnb.com.ph pnb.bank.in", "word"),  # and India's PNB
    _brand("LBC Express", "lbc", "lbcexpress.com", "word"),
    _brand("J&T Express", "jtexpress jntexpress", "jtexpress.ph jtexpress.com"),
    _brand("Ninja Van", "ninjavan", "ninjavan.co"),
    _brand("PHLPost", "phlpost", "phlpost.gov.ph"),
    _brand("PhilHealth", "philhealth", "philhealth.gov.ph"),
    _brand("Pag-IBIG", "pagibig", "pagibigfund.gov.ph"),
    _brand("SSS", "sss", "sss.gov.ph", "word"),
    _brand("BIR", "bir", "bir.gov.ph", "word"),
    _brand("Meralco", "meralco", "meralco.com.ph"),
    _brand("PLDT", "pldt", _SMART_DOMAINS, "acronym"),
    _brand("Smart", "smart", _SMART_DOMAINS, "everyday", hints=_SMART_HINTS),
    _brand("Globe", "globe", "globe.com.ph", "everyday", hints=_GLOBE_HINTS),
    _brand("Grab", "grabpay", _GRAB_DOMAINS, "acronym"),
    _brand("Grab", "grab", _GRAB_DOMAINS, "everyday", hints=_GRAB_HINTS),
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
    # "Pag-ibig" is also the word for love: "Pag-ibig sa Bayan" is not the fund.
    (re.compile(r"\bpag[ -]ibig\b(?! (?:sa|ng|na|at|ko|mo|ay)\b)"), "pagibig"),
    (re.compile(r"\bgo ?tyme\b"), "gotyme"),
    (re.compile(r"\bgrab pay\b"), "grabpay"),
    (re.compile(r"\bphil ?post\b"), "phlpost"),
)


def normalize_host(host: str) -> str:
    return host.strip().strip(".").lower()


def _suffix_length(labels: List[str]) -> int:
    """How many labels at the end are shared by everyone: 1 for .com, 2 for .com.ph."""
    if labels[-2:] == ["bank", "in"]:
        return 2  # reserved for Indian banks
    return 2 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL else 1


def registrable_domain(host: str) -> str:
    """The part someone had to register: mail.bdo.com.ph -> bdo.com.ph (small heuristic)."""
    labels = normalize_host(host).split(".")
    return ".".join(labels[-(_suffix_length(labels) + 1) :])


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


def _made_of_hints(text: str, hints: FrozenSet[str] = HINT_WORDS) -> bool:
    """True if the text is nothing but hint words run together. One pass over the letters."""
    reachable = {0}
    for start in range(len(text)):
        if start in reachable:
            reachable.update(start + len(w) for w in hints if text.startswith(w, start))
    return len(text) in reachable


def _uses_word(token: str, keyword: str, hints: FrozenSet[str] = HINT_WORDS) -> bool:
    """bdo, bdoonline, mybdo - but not words that merely contain the letters."""
    if token == keyword:
        return True
    if token.startswith(keyword) and _made_of_hints(token[len(keyword) :], hints):
        return True
    return token.endswith(keyword) and _made_of_hints(token[: -len(keyword)], hints)


def _label_tokens(host: str) -> List[List[str]]:
    labels = normalize_host(host).split(".")
    names = labels[: -_suffix_length(labels)][:20]
    return [[t for t in re.split(r"[-_]", label) if t][:20] for label in names]


def _hint_beside(tokens: List[str], at: int, hints: FrozenSet[str]) -> bool:
    """Is a hint right next to the name? General words in between are skipped."""
    if at > 0 and tokens[at - 1] in hints:
        return True
    for token in tokens[at + 1 :]:
        if token in hints:
            return True
        if token not in HINT_WORDS:
            return False
    return False


def _imitates_everyday(host: str, labels: List[List[str]], brand: Brand) -> bool:
    """smart-rewards.site, but not smartbuy.site, smart-id.site or support.smart.site."""
    if any(f".{host}".find(f".{domain}.") >= 0 for domain in brand.domains):
        return True  # globe.com.ph.other.site
    throwaway = top_level(host) in SUSPICIOUS_TLDS
    groups = labels + [[t for label in labels for t in label]] if throwaway else labels
    for tokens in groups:
        for at, token in enumerate(tokens):
            for keyword in brand.keywords:
                for form in (token, _undisguise(token)):
                    if form == keyword:
                        if _hint_beside(tokens, at, brand.hints):
                            return True
                    # Real companies have run-together names such as SmartClaim, so those
                    # only count on a web ending that is often abused.
                    elif throwaway and _uses_word(form, keyword, brand.hints):
                        return True
    return False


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
    labels = _label_tokens(host)
    tokens = [t for label in labels for t in label][:20]
    for brand in BRANDS:
        if brand.kind == "everyday":
            if _imitates_everyday(host, labels, brand):
                return brand
        elif _imitates(tokens, brand):
            return brand
    return None


# Words that can stand before an everyday brand name: "Your Globe Bill", not "Boston Globe".
_LEAD_WORDS = HINT_WORDS | frozenset("at by dear from hello hi new re the via with your".split())


def _claims_everyday(tokens: List[str], brand: Brand, sender_domain: str) -> bool:
    # A bare "Maya" is usually a person. It only counts from a throwaway address.
    if len(tokens) == 1 and top_level(sender_domain) in SUSPICIOUS_TLDS:
        return _undisguise(tokens[0]) in brand.keywords
    for at, token in enumerate(tokens):
        if at > 0 and tokens[at - 1] not in _LEAD_WORDS:
            continue
        for form in (token, _undisguise(token)):
            if form in brand.keywords:
                if _hint_beside(tokens, at, brand.hints):
                    return True
            elif any(_uses_word(form, k, brand.hints) for k in brand.keywords):
                return True
    return False


def _claims(tokens: List[str], brand: Brand, sender_domain: str) -> bool:
    if brand.kind == "everyday":
        return _claims_everyday(tokens, brand, sender_domain)
    plain = [_undisguise(t) for t in tokens]
    for keyword in brand.keywords:
        if keyword not in tokens and keyword not in plain:
            continue
        if brand.kind != "word" or any(t in HINT_WORDS for t in tokens if t != keyword):
            return True
        if len(tokens) == 1 and registrable_domain(sender_domain) not in FREE_MAIL:
            return True
    return False


def find_brand_in_name(name: str, sender_domain: str = "") -> Optional[Brand]:
    """The brand a sender name claims. Cautious with names people have, such as Maya."""
    text = name.lower()[:500]
    for pattern, joined in _SPOKEN:
        text = pattern.sub(joined, text)
    # Ignore any email address written inside the name; that has its own check.
    text = " ".join(word for word in text.split() if "@" not in word[1:-1])
    tokens = re.findall(r"[a-z0-9]+", text)[:40]
    claimed = [brand for brand in BRANDS if _claims(tokens, brand, sender_domain)]
    # "Globe Rewards via GCash" from Globe itself names two brands and hides nothing.
    own = [brand for brand in claimed if is_official(sender_domain, brand)]
    return next(iter(own or claimed), None)
