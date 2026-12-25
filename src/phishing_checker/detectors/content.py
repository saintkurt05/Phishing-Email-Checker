"""Does the wording push, scare or tempt the reader? Covers English and common Tagalog."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Pattern

from ..models import Category, ParsedEmail, RedFlag, Severity
from ..textutil import evidence

MAX_SCAN_CHARS = 200_000


def _any(*patterns: str) -> Pattern[str]:
    return re.compile("|".join(f"(?:{p})" for p in patterns), re.IGNORECASE)


@dataclass(frozen=True)
class _Rule:
    id: str
    severity: Severity
    points: int
    title: str
    explanation: str
    why: str
    pattern: Pattern[str]


_ACTION = (
    r"(?:enter|confirm|verify|provide|submit|update|send|type|input|share|give|validate|"
    r"re-?enter|reply with|i-?enter|i-?verify|i-?confirm|i-?send|ilagay|ibigay|kumpirmahin|"
    r"i-?update|mag-?verify)"
)
_SECRET = (
    r"(?:passwords?|passcode|m-?pin|pin\b|otps?\b|one[- ]time (?:password|pin|passcode|code)|"
    r"cvv|cvc|card (?:number|details)|(?:login|log-in|account|bank|billing) (?:details|"
    r"information|credentials)|credentials|security code|verification code|user ?name)"
)
_FEE = r"(?:delivery|re-?delivery|shipping|customs|handling|processing|release|clearance)"

_RULES = (
    _Rule(
        "credential_request", Severity.HIGH, 15,
        "Asks for passwords, codes or account details",
        "The email wants you to confirm your account or give private login details.",
        "Banks and e-wallets do not ask for your password, MPIN or OTP by email. Whoever has "
        "them can empty your account.",
        _any(
            rf"\b{_ACTION}\b[^.!?]{{0,60}}\b{_SECRET}",
            r"\b(?:verify|confirm|validate|re-?activate|unlock|i-?verify)\b[^.!?]{0,25}\b"
            r"(?:account|identity|wallet)\b",
            r"\b(?:log|sign) ?in\b[^.!?]{0,40}\b(?:verify|confirm|restore|unlock|validate)\b",
        ),
    ),
    _Rule(
        "threat_language", Severity.MEDIUM, 12,
        "Threatens you with a loss",
        "The email warns that something bad will happen, such as a locked account or a "
        "returned parcel.",
        "Fear makes people act before they think. Real companies rarely threaten by email.",
        _any(
            r"\b(?:account|wallet|access|card|parcel|package|profile|funds?)\b[^.!?]{0,60}\b"
            r"(?:suspen(?:ded|sion)|lock(?:ed|ing)?|de-?activat(?:ed|ion)|terminat(?:ed|ion)|"
            r"clos(?:ed|ure)|restricted|blocked|disabled|frozen|has been limited|"
            r"returned to (?:the )?sender|forfeit(?:ed)?|disposed)\b",
            r"\bpermanent(?:ly)? (?:lock|suspend|block|clos|delet|disabl|lose)\w*",
            r"\blegal action\b",
            r"\bunauthori[sz]ed (?:log-?in|access|transaction|transfer|activity|device)\b",
            r"\bma(?:sususpinde|susupinde|ba-?block|b-?block|isasara|la-?lock|i-?lock)\b",
            r"\bma-?(?:suspend|block|lock|deactivate|disable|terminate|close)\b",
            r"\b(?:isasara|sususpindihin|ibabalik sa sender)\b",
        ),
    ),
    _Rule(
        "urgency_language", Severity.MEDIUM, 10,
        "Pressures you to act fast",
        "The email sets a short deadline or tells you to act right away.",
        "Rushing you is deliberate. It leaves no time to check with the company or a friend.",
        _any(
            r"\b(?:within|in the next|in less than|sa loob ng) (?:the next )?"
            r"(?:\d{1,2}|one|two|twelve|twenty-four|forty-eight) ?(?:hours?|hrs?|minutes?|mins?|oras)\b",
            r"\burgent(?:ly)?\b",
            r"\bimmediate(?:ly)? (?:action|attention|response|verif\w+)\b",
            r"\bimmediately\b",
            r"\b(?:act|respond|verify|confirm|claim|pay) (?:it )?(?:now|today|immediately)\b",
            r"\bfinal (?:notice|warning|reminder|attempt)\b",
            r"\b(?:expires?|ends?) (?:today|tonight|in \d+ (?:hours?|minutes?))\b",
            r"\b(?:kaagad|agad(?:-agad)?|ngayon din|ngayon na)\b",
        ),
    ),
    _Rule(
        "reward_bait", Severity.MEDIUM, 10,
        "Offers a prize or free money",
        "The email promises a reward, cashback or prize you did not ask for.",
        "If it sounds too good to be true, it usually is. The prize is bait for your details.",
        _any(
            r"\byou(?:'ve| have|’ve)?(?: been)? (?:won|selected|chosen)\b",
            r"\bcongratulations\b[^.!?]{0,80}\b(?:won|winner|selected|chosen|reward|prize|cash)",
            r"\bclaim (?:your|the|my|this)\b[^.!?]{0,30}\b"
            r"(?:prize|rewards?|cash ?back|bonus|gift|voucher|winnings)",
            r"\b(?:lucky|raffle) (?:winner|draw)\b",
            r"(?:₱|\bphp|\bp) ?\d[\d,.]*[^.!?]{0,30}\b"
            r"(?:cash ?back|bonus|reward|prize|voucher|credits?)\b",
            r"\b(?:nanalo ka|panalo ka|premyo|libreng (?:pera|load))\b",
        ),
    ),
    _Rule(
        "payment_request", Severity.MEDIUM, 10,
        "Asks you to pay a fee",
        "The email asks for a payment, often a small one, before something can continue.",
        "A small fee feels harmless, but the payment page is where your card or e-wallet "
        "details get stolen.",
        _any(
            r"\b(?:pay|settle|bayaran|magbayad)\b[^.!?]{0,50}\b(?:fees?|charges?|balance|duty|"
            r"duties|customs|shipping)\b",
            rf"\b(?:unpaid|outstanding|small|pending)\b[^.!?]{{0,20}}\b{_FEE}? ?(?:fee|charge)\b",
            r"\bsend\b[^.!?]{0,30}\b(?:gift cards?|bitcoin|crypto)\b",
        ),
    ),
    _Rule(
        "generic_greeting", Severity.LOW, 4,
        "Does not greet you by name",
        "The email uses a general greeting instead of your name.",
        "Companies you deal with know your name. Scammers send the same text to thousands.",
        _any(
            r"\bdear (?:valued |our |loyal )*(?:customer|client|user|member|subscriber|"
            r"account ?holder|cardholder|recipient|sir|madam|ma'am|[a-z]+ (?:user|customer|member))\b",
            r"\bvalued (?:customer|client|member|user)\b",
            r"\bmahal na(?:ming)? (?:customer|kliyente|kostumer|user)\b",
        ),
    ),
)  # fmt: skip

# "We will never ask for your OTP" is good advice, not a request.
_CONDITION = re.compile(
    r"\b(?:if|unless|when) (?:you |we )?(?:do not|don't|don’t|cannot|can't|fail to)\b", re.IGNORECASE
)
_SAFETY_ADVICE = re.compile(
    r"\b(?:never|not|cannot|won't|won’t|don't|don’t|huwag|wag|hindi)\b[^.!?]{0,50}\b"
    r"(?:ask|asks|asking|shar(?:e|ing)|giv(?:e|ing)|send|disclos(?:e|ing)|request|provid(?:e|ing)|"
    r"enter|reveal|type|submit|hihingi|hinihingi|ibigay|ibahagi|i-?share|i-?send)\b",
    re.IGNORECASE,
)
# "We reply within 24 hours" is a promise, not pressure.
_SERVICE_PROMISE = re.compile(
    r"\b(?:we|our team|support)\b[^.!?]{0,40}\b(?:reply|respond|get back|answer|ship|deliver)\b",
    re.IGNORECASE,
)


def check_content(email: ParsedEmail) -> List[RedFlag]:
    sentences = _sentences(f"{email.subject}\n\n{email.visible_text}"[:MAX_SCAN_CHARS])
    flags = []
    for rule in _RULES:
        matches: List[str] = []
        for sentence in sentences:
            if rule.pattern.search(sentence) and not _is_harmless(rule.id, sentence):
                if sentence not in matches:
                    matches.append(sentence)
        if matches:
            flags.append(_to_flag(rule, matches))
    if email.has_form:
        flags.append(RedFlag(
            "html_form", Category.CONTENT, Severity.HIGH, "Contains a form to fill in",
            "The email has input boxes built into the message itself.",
            "Real companies send you to their website or app to log in. A form inside an email "
            "sends whatever you type straight to the sender.",
            20, ["The message contains a web form or password box"],
        ))  # fmt: skip
    return flags


def _sentences(text: str) -> List[str]:
    parts = re.split(r"(?<=[.!?])\s+|\n\s*\n", text)
    return [" ".join(p.split()) for p in parts if p.strip()]


def _is_harmless(rule_id: str, sentence: str) -> bool:
    if rule_id == "credential_request":
        return bool(_SAFETY_ADVICE.search(_CONDITION.sub(" ", sentence)))
    if rule_id == "urgency_language":
        return bool(_SERVICE_PROMISE.search(sentence))
    return False


def _to_flag(rule: _Rule, matches: List[str]) -> RedFlag:
    return RedFlag(
        rule.id, Category.CONTENT, rule.severity, rule.title, rule.explanation, rule.why,
        rule.points, [evidence(_around(rule.pattern, m)) for m in matches[:3]],
    )  # fmt: skip


def _around(pattern: Pattern[str], sentence: str) -> str:
    """Trim very long sentences to the part that matched."""
    match = pattern.search(sentence)
    if not match or len(sentence) <= 150:
        return sentence
    start = max(0, match.start() - 40)
    return ("..." if start else "") + sentence[start:]
