"""Does the wording push, scare or tempt the reader? Covers English, Tagalog and the Taglish mix."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Match, Pattern

from ..models import CRITICAL_FLOOR, Category, ParsedEmail, RedFlag, Severity
from ..textutil import evidence

MAX_SCAN_CHARS = 200_000
MAX_EVIDENCE = 3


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


# Filipino verbs are written many ways: i-verify, iverify, ive-verify, ma-verify, mag-verify.
_TL = r"(?:i|ma|mai|mag|paki|pa|na)-?(?:ve-?|co-?|u-?|se-?|e-?)?"
_ACTION = (
    r"(?:enter|confirm|verify|provide|submit|update|send|type|input|share|give|validate|"
    r"fill (?:in|out|up)|"
    rf"re-?enter|reply with|{_TL}(?:enter|verify|confirm|send|type|input|submit|provide|update|"
    r"validate|reply|text|share)|ilagay|ibigay|ibahagi|ipadala|ipasok|itype|isend|"
    r"k[uo]mpirmahin|beripikahin|bigyan)"
)
_SECRET = (
    r"(?:passwords?|passcode|m-?pin|pin\b|otps?\b|one[- ]time (?:password|pin|passcode|code)|"
    r"cvv|cvc|card (?:number|details)|(?:login|log-in|account|bank|billing) (?:details|"
    r"information|credentials)|credentials|security code|verification code|user ?name)"
)
_ACCOUNT = r"(?:accounts?|identity|wallet|pagkakakilanlan)"
_FEE = r"(?:delivery|re-?delivery|shipping|customs|handling|processing|release|clearance)"

# ma-suspend, masu-suspend, isu-suspend, na-lock, maba-block, isususpinde, ide-deactivate
_TL_LOSS = (
    r"(?:(?:na|ma|i|mai)-?(?:su-?|ba-?|bi-?|la-?|lo-?|li-?|de-?|di-?|te-?|fi-?|ka-?|re-?|"
    r"clo-?|ko-?)?(?:suspend|suspinde|block|lock|deactivate|disable|terminate|close|freeze|"
    r"restrict|limit|kansela)(?:hin|in|ed)?|(?:su-?)?su-?sp[ei]ndihin|(?:ma)?i?sasara|ipasasara)"
)
_TL_TARGET = (
    r"(?:accounts?|wallet|card|access|number|numero|sim|profile|linya|serbisyo)\b"
    r"(?! (?:ko|namin|natin)\b)"
)
_PARCEL = r"(?:parcel|package|padala|shipment|kargamento)"
_YOURS = r"(?:iyong|inyong|your|mo|ninyo)"
_TL_NOW = r"(?:ngayon|agad|kaagad|agad-agad)"
_PARTICLES = r"(?:(?:mo|po|na|ito|niyo|ninyo|nang|muna) ){0,3}"
_PRIZE = r"(?:prize|premyo|rewards?|cash ?back|bonus|gift|voucher|winnings|regalo|gantimpala)"
# Verbs that only matter to a scammer, so a colleague's "reply immediately" stays quiet.
_PUSH = (
    r"(?:respond|act|verify|click|log ?in|sign ?in|claim|settle|pay your|"
    r"(?:confirm|update) your|i-?verify|ma-?verify|mag-?verify|i-?click|i-?claim|mag-?log-? ?in|"
    r"kumilos|umaksyon|(?:i-?confirm|k[uo]mpirmahin|i-?update) (?:ang )?(?:iyong|inyong))"
)

_RULES = (
    _Rule(
        "credential_request", Severity.HIGH, 15,
        "Asks for passwords, codes or account details",
        "The email wants you to confirm your account or give private login details.",
        "Banks and e-wallets do not ask for your password, MPIN or OTP by email. Whoever has "
        "them can empty your account.",
        _any(
            rf"\b{_ACTION}\b[^.!?]{{0,60}}\b{_SECRET}",
            r"\b(?:verify|confirm|validate|re-?activate|unlock)\b[^.!?]{0,20}\b"
            rf"(?:your|iyong|inyong|this|ang)\b[^.!?]{{0,20}}\b{_ACCOUNT}\b",
            rf"\b(?:verify|validate|re-?activate|unlock) {_ACCOUNT}\b",
            rf"\b(?:{_TL}(?:verify|confirm|validate|re-?activate|unlock)|k[uo]mpirmahin|"
            rf"beripikahin)\b[^.!?]{{0,30}}\b{_ACCOUNT}\b",
            rf"\b(?:i-?verify|mag-?verify) {_PARTICLES}{_TL_NOW}\b",
            r"\b(?:log|sign) ?in\b[^.!?]{0,40}\b(?:verify|confirm|restore|unlock|validate)\b",
            r"\b(?:i-?click|pindutin|buksan)\b[^.!?]{0,30}\blink\b[^.!?]{0,40}\b"
            r"(?:i-?|ma-?|mag-?)?(?:verify|unlock|re-?activate)\b",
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
            rf"\b{_TL_LOSS}\b[^.!?]{{0,40}}\b{_TL_TARGET}",
            rf"\b{_TL_TARGET}[^.!?]{{0,40}}\b{_TL_LOSS}\b",
            r"\b(?:mawawala|mawawalan)\b[^.!?]{0,30}\b(?:account|access|wallet)\b",
            r"\bibabalik (?:\w+ ){0,3}sa sender\b",
            rf"\bna(?:ka)?-?hold\b[^.!?]{{0,30}}\b{_PARCEL}\b(?! (?:ko|natin|namin)\b)",
            rf"\b{_PARCEL}\b(?! (?:ko|natin|namin)\b)[^.!?]{{0,30}}\b"
            r"(?:na(?:ka)?-?hold|held (?:at|by) customs)\b",
            rf"\bna(?:ka)?-?pending\b[^.!?]{{0,20}}\b{_YOURS}\b[^.!?]{{0,20}}\b{_PARCEL}\b",
            rf"\b{_YOURS}\b[^.!?]{{0,20}}\b{_PARCEL}\b[^.!?]{{0,30}}\bna(?:ka)?-?pending\b",
        ),
    ),
    _Rule(
        "urgency_language", Severity.MEDIUM, 10,
        "Pressures you to act fast",
        "The email sets a short deadline or tells you to act right away.",
        "Rushing you is deliberate. It leaves no time to check with the company or a friend.",
        _any(
            r"\b(?:within|in the next|in less than|sa loob ng) (?:the next |susunod na )?"
            r"(?:\d{1,2}|one|two|twelve|twenty-four|forty-eight) ?(?:na )?"
            r"(?:hours?|hrs?|minutes?|mins?|minuto|oras)\b",
            r"\burgent(?:ly)?\b[^.!?]{0,60}\b(?:respond|action|attention|account|wallet|verif\w+|"
            r"password|security|payment|parcel|click|claim)\b",
            r"\b(?:action|response|attention) (?:is )?(?:urgently )?(?:required|needed) "
            r"(?:urgently|immediately)\b",
            r"\bimmediate (?:action|attention|response|verif\w+|payment)\b",
            r"\bimmediately (?:respond|verify|confirm|click|log ?in|sign ?in|update your)\b",
            rf"\b{_PUSH}\b[^.!?]{{0,40}}\b(?:immediately|urgently|agad|kaagad|ngayon (?:din|na))\b"
            r"(?! (?:after|before|following|pagkatapos))",
            rf"\b(?:agad|kaagad|ngayon (?:din|na)) {_PARTICLES}{_PUSH}\b",
            rf"\b(?:agad|kaagad) na {_PUSH}\b",
            rf"\b(?:i-?verify|i-?click|i-?claim|mag-?verify|mag-?log-? ?in) {_PARTICLES}ngayon\b",
            r"\b(?:act|respond|verify|confirm|claim|pay) (?:it )?(?:now|immediately)\b",
            r"\b(?:act|verify|claim|pay) (?:it )?today\b",
            r"\b(?:final|huling) (?:notice|warning|reminder|attempt|abiso|babala|paalala)\b",
            r"\b(?:expires?|ends?) (?:today|tonight|in \d{1,3} (?:hours?|minutes?))\b",
            r"\b(?:mag|ma|mage|mae|nag)-?(?:e-?)?(?:expire|xpire)\b[^.!?]{0,30}\b"
            r"(?:ngayon|mamaya|bukas|sa loob)\b",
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
            rf"\bclaim (?:your|the|my|this)\b[^.!?]{{0,30}}\b{_PRIZE}",
            r"\b(?:lucky|raffle) (?:winner|draw)\b",
            r"(?:₱|\bphp|\bp) ?\d[\d,.]*[^.!?]{0,30}\b"
            r"(?:cash ?back|bonus|reward|prize|voucher|credits?)\b",
            # "Nanalo ka ba?" and "Nanalo ka pala!" are what a friend would say.
            r"\b(?:na|pa)nalo (?:ka|kayo|po kayo)\b(?! (?:ba|pala|na ba|daw|raw)\b)",
            r"\bnapili (?:ka|kayo|po kayo|ang (?:iyong|inyong) (?:number|numero|account|email))\b"
            r"[^.!?]{0,60}\b(?:winner|manalo|nanalo|raffle|promo|libre|premyo|prize|reward)",
            rf"\b(?:i-?)?(?:c|k)(?:la-?c)?laim(?:in)?\b[^.!?]{{0,20}}\b{_YOURS}\b"
            rf"[^.!?]{{0,30}}\b{_PRIZE}",
            rf"\b(?:kunin|makukuha|matatanggap)\b[^.!?]{{0,20}}\b{_YOURS}\b[^.!?]{{0,30}}\b{_PRIZE}",
            r"\b(?:iyong|inyong) (?:premyo|gantimpala)\b|\bpremyo (?:mo|ninyo)\b",
            r"\blibreng (?:pera|load)\b",
        ),
    ),
    _Rule(
        "payment_request", Severity.MEDIUM, 10,
        "Asks you to pay a fee",
        "The email asks for a payment, often a small one, before something can continue.",
        "A small fee feels harmless, but the payment page is where your card or e-wallet "
        "details get stolen.",
        _any(
            r"\b(?:pay|settle|(?:paki-?)?bayaran|magbayad|i-?settle|magpadala)\b[^.!?]{0,50}\b"
            r"(?:fees?|charges?|balance|duty|duties|customs|shipping)\b",
            rf"\b(?:unpaid|outstanding|small|pending)\b[^.!?]{{0,20}}\b{_FEE}? ?(?:fee|charge)\b",
            rf"\b{_FEE} (?:fee|charge)\b[^.!?]{{0,40}}\b(?:bayaran|magbayad)\b",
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
            r"account ?holder|cardholder|recipient|sir|madam|ma'am|"
            r"[a-z]{1,30} (?:user|customer|member))\b",
            r"\bvalued (?:customer|client|member|user)\b",
            r"\b(?:mina)?mahal (?:na|naming) (?:\w+ )?"
            r"(?:customer|kliyente|kostumer|user|miyembro|subscriber)\b",
        ),
    ),
)  # fmt: skip

# The patterns below mark harmless clauses. Only the clause itself is ignored, never the rest
# of the sentence, so a scam cannot hide behind "We never ask for your OTP, but...".
_CONDITION = (
    r"\b(?:if|unless|when) (?:you |we )?(?:do not|don't|don’t|cannot|can't|fail to)\b"
    r"|\b(?:kung|kapag|pag) (?:hindi|di)\b"
)
_TURN = (  # words after which a real request may follow
    r"(?:but|however|instead|please|kindly|until|unless|without|hangga\w*|pero|ngunit|subalit|"
    r"kundi|kaya|paki\w*)\b"
)
_NOT_ADVICE = r"(?:forget|hesitate|ignore|delay|wait|fail|(?:\w{1,12}-?)?(?:kalimut|atubili)\w*)\b"
_TAIL = rf"(?:(?!\b{_TURN})(?!, ?(?:then )?{_ACTION}\b)[^.!?;:]){{0,160}}"
# A company's promise covers a whole list: "never ask you to click a link, enter your PIN".
_PROMISE_TAIL = rf"(?:(?!\b{_TURN})[^.!?;:]){{0,160}}"
_NEVER = (
    r"\b(?:never|cannot|can't|can’t|won't|won’t|don't|don’t|doesn't|doesn’t|"
    r"(?:do|does|will|would|should|must|may|can) not|(?:is|are|am) not(?= ask)|"
    r"no (?:one|bank|employee|staff)|nobody|(?:hinding-)?hindi|huwag|wag|bawal|walang)\b"
)
_GAP = rf"(?:(?!\b{_NOT_ADVICE})(?!\b{_TURN})[^.!?;:,]){{0,50}}?"
_ASK = (
    r"\b(?:ask|asks|asking|request|requests|requesting|require|hihingi|hihingin|hinihingi|"
    r"humihingi|manghihingi|hihilingin)\b"
)
_GIVE = (
    r"\b(?:shar(?:e|ing)|giv(?:e|ing)|send|disclos(?:e|ing)|provid(?:e|ing)|enter|reveal|type|"
    r"fill(?:ing)? (?:in|out|up)|"
    r"submit|ibigay|ibibigay|ibahagi|ipamigay|ipaalam|sabihin|ilagay|magbigay|i-?share|i-?send|"
    r"i-?enter|i-?type|mag-?share)\b"
)
_BEWARE = (
    r"\b(?:beware of|watch out for|be (?:careful|wary) of|mag-?ingat (?:po |kayo )*sa|"
    r"(?:scammers?|fraudsters?|manloloko|scam emails?|phishing emails?)"
    r"(?= (?:may|will|can|often|ask|pretend|who|that|na)\b))"
)
_SAFETY_ADVICE = (
    rf"{_NEVER}{_GAP}{_ASK}{_PROMISE_TAIL}|{_NEVER}{_GAP}{_GIVE}{_TAIL}|"
    rf"{_BEWARE}{_PROMISE_TAIL}"
)
# "We reply within 24 hours" is a promise, not pressure. "We need you to reply" is not one.
_SERVICE_PROMISE = (
    r"\b(?:we|our team|support)\b(?:(?!\byou)[^.!?,;]){0,40}\b(?:reply|respond|get back|answer|"
    r"ship|deliver)\b[^.!?,;]{0,80}"
    r"|\b(?:sasagot|sasagutin|tutugon|babalikan|ipapadala)\b[^.!?,;]{0,20}\b(?:kami|namin)\b"
    r"[^.!?,;]{0,80}"
    r"|\b(?:ships?|shipped|delivered|arrives?|darating)\b[^.!?,;]{0,30}\b(?:within|sa loob ng)\b"
    r"[^.!?,;]{0,40}"
    r"|\b(?:code|otp)\b[^.!?,;]{0,20}\bexpires? in \d{1,3} (?:minutes?|hours?)\b"
)
_NO_LOSS = (
    r"\b(?:not|never|won't|won’t|hindi|hinding-hindi)(?: (?:be|get|been|po|na|naman)){0,2} "
    r"[\w-]{1,30}"
)
_NO_FEE = (
    r"\b(?:no need|not|don't|don’t|never|hindi|huwag|wag)\b[^.!?,;:]{0,30}\b"
    r"(?:pay|settle|bayaran|magbayad|magpadala)\b[^.!?,;:]{0,50}"
)


def _clauses(pattern: str) -> Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


_IF_NOT = _clauses(_CONDITION)
_HARMLESS = {
    "credential_request": _clauses(_SAFETY_ADVICE),
    "urgency_language": _clauses(_SERVICE_PROMISE),
    "threat_language": _clauses(_NO_LOSS),
    "payment_request": _clauses(_NO_FEE),
}


def check_content(email: ParsedEmail) -> List[RedFlag]:
    sentences = _sentences(f"{email.subject}\n\n{email.visible_text}"[:MAX_SCAN_CHARS])
    flags = []
    for rule in _RULES:
        matches: List[str] = []
        for sentence in sentences:
            found = _find(rule, sentence)
            if found and found not in matches:
                matches.append(found)
                if len(matches) == MAX_EVIDENCE:
                    break
        if matches:
            flags.append(RedFlag(
                rule.id, Category.CONTENT, rule.severity, rule.title, rule.explanation, rule.why,
                rule.points, matches,
            ))  # fmt: skip
    if email.has_credential_form:
        flags.append(RedFlag(
            "credential_form", Category.CONTENT, Severity.HIGH,
            "Contains a form that asks for a password, code or card",
            "The email has boxes inside the message where you are asked to type private details.",
            "Real companies never collect a password, PIN, OTP or card number inside an email. "
            "Whatever you type goes straight to the sender.",
            30, ["The message contains a form that asks for private details"],
            critical_floor=CRITICAL_FLOOR,
        ))  # fmt: skip
    elif email.has_form:
        flags.append(RedFlag(
            "html_form", Category.CONTENT, Severity.MEDIUM, "Contains a form to fill in",
            "The email has input boxes built into the message itself.",
            "Some surveys and newsletters do this, but what you type goes to whoever made the "
            "form. Do not put private details in it.",
            8, ["The message contains a web form"],
        ))  # fmt: skip
    return flags


def _find(rule: _Rule, sentence: str) -> str:
    """The matching part of a sentence, or "" if there is none or it is harmless."""
    if not rule.pattern.search(sentence):
        return ""
    text = sentence
    harmless = _HARMLESS.get(rule.id)
    if harmless:
        # Full stops keep the length and stop a match from reaching across the gap.
        text = harmless.sub(_blank, _IF_NOT.sub(_blank, text))
    match = rule.pattern.search(text)
    return evidence(_around(sentence, match.start())) if match else ""


def _blank(match: Match[str]) -> str:
    return "." * len(match.group())


def _sentences(text: str) -> List[str]:
    parts = re.split(r"(?<=[.!?])\s+|\n\s*\n", text)
    return [" ".join(p.split()) for p in parts if p.strip()]


def _around(sentence: str, position: int) -> str:
    """Trim very long sentences to the part that matched."""
    if len(sentence) <= 150:
        return sentence
    start = max(0, position - 40)
    return ("..." if start else "") + sentence[start : start + 400]
