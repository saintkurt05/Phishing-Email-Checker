"""Did the email pass the identity checks (SPF, DKIM, DMARC) run by the receiving server?"""

from __future__ import annotations

import re
from typing import Dict, List, NamedTuple, Optional, Set

from ..domains import (
    FREE_MAIL,
    find_brand_in_name,
    find_imitated_brand,
    is_known_official,
    normalize_host,
    registrable_domain,
    same_organization,
)
from ..models import Category, ParsedEmail, RedFlag, Severity
from ..textutil import evidence

MAX_HEADER_CHARS = 10_000
MAX_TRACE_HEADERS = 50  # RFC 8617 allows at most 50 ARC steps

# Anyone can build a valid ARC chain that says anything. These large providers record what
# they really saw, so a chain made only by them (and the receiving server) is proof.
_TRUSTED_SEALERS = frozenset(
    "google.com microsoft.com yahoo.com messagingengine.com zohomail.com".split()
)

_NOT_CONFIRMED = {"none", "neutral", "temperror", "permerror", "unknown", "policy"}


def _flag(
    id: str, severity: Severity, points: int, title: str, explanation: str, why: str, item: str
) -> RedFlag:
    return RedFlag(id, Category.AUTHENTICATION, severity, title, explanation, why, points, [item])


class _Result(NamedTuple):
    method: str
    verdict: str
    details: Dict[str, str]  # such as {"header.d": "example.com"}


class _Results(NamedTuple):
    server: str  # who ran the checks; Microsoft 365 leaves it out
    checks: List[_Result]

    def verdict(self, method: str) -> Optional[str]:
        verdicts = [c.verdict for c in self.checks if c.method == method]
        return "pass" if "pass" in verdicts else (verdicts[0] if verdicts else None)


def check_authentication(email: ParsedEmail) -> List[RedFlag]:
    headers = email.header_values("Authentication-Results")[:MAX_TRACE_HEADERS]
    results = [_read_results(value) for value in headers]
    # Only the top header was written by the receiving server. The rest may be forged.
    trusted = results[0] if results else _Results("", [])
    email.auth.arc = next((c.verdict for c in trusted.checks if c.method == "arc"), None)

    forwarded = _forwarding(email, trusted)
    flags = [] if forwarded == "proven" else _verdict_flags(email, bool(forwarded))
    misaligned = None if forwarded else _dkim_misaligned(email, trusted)
    conflict = _conflict(email, results, bool(forwarded))
    return flags + [f for f in (misaligned, conflict) if f]


def _verdict_flags(email: ParsedEmail, forwarded: bool) -> List[RedFlag]:
    auth = email.auth
    if not (auth.spf or auth.dkim or auth.dmarc):
        return [_flag(
            "auth_missing", Severity.LOW, 5,
            "No identity check results in this file",
            "This file does not include SPF, DKIM or DMARC results, so we cannot confirm that "
            "the sender is who they say they are.",
            "Mail providers normally record these checks when an email arrives. They may be "
            "missing because of how the file was saved, so this is a gap, not proof of a scam.",
            "Authentication-Results: no SPF, DKIM or DMARC result found",
        )]  # fmt: skip

    flags: List[RedFlag] = []
    # Forwarding breaks these checks, so a failure says less when the chain vouches for it.
    eased = forwarded or auth.dmarc == "pass"

    if auth.spf in ("fail", "hardfail"):
        flags.append(_flag(
            "spf_fail",
            Severity.LOW if eased else Severity.HIGH,
            4 if eased else 12,
            "SPF failed: the sending server was not approved",
            "The domain owner publishes a list of servers allowed to send its mail. This email "
            "came from a server that is not on the list.",
            "This is like a letter with a bank's name on it that was not posted by the bank. "
            "Automatic forwarding can also cause it.",
            f"spf={auth.spf}",
        ))  # fmt: skip
    elif auth.spf == "softfail":
        flags.append(_flag(
            "spf_softfail",
            Severity.LOW if eased else Severity.MEDIUM,
            3 if eased else 8,
            "SPF soft fail: the sending server is probably not approved",
            "The domain owner says this server is probably not allowed to send its mail.",
            "It is a weaker warning than a full fail, but real company mail rarely gets it.",
            "spf=softfail",
        ))  # fmt: skip
    elif auth.spf in _NOT_CONFIRMED:
        flags.append(_flag(
            "spf_none", Severity.LOW, 4,
            "SPF could not confirm the sending server",
            "There was no usable list of approved servers to check this email against.",
            "Established companies almost always publish this list. New scam domains often do not.",
            f"spf={auth.spf}",
        ))  # fmt: skip

    if auth.dkim in ("fail", "invalid"):
        flags.append(_flag(
            "dkim_fail",
            Severity.LOW if eased else Severity.HIGH,
            4 if eased else 12,
            "DKIM failed: the digital seal is broken",
            "The email carries a digital signature, but it does not check out.",
            "Think of it as a broken seal on an envelope. The message was changed on the way, "
            "or the signature was faked.",
            f"dkim={auth.dkim}",
        ))  # fmt: skip
    elif auth.dkim in _NOT_CONFIRMED:
        flags.append(_flag(
            "dkim_none", Severity.LOW, 5,
            "DKIM could not confirm the email: no valid digital seal",
            "The email has no usable digital signature, so nothing proves it was not altered.",
            "Banks and e-wallets sign their emails. A missing signature is unusual for them.",
            f"dkim={auth.dkim}",
        ))  # fmt: skip

    if auth.dmarc == "fail":
        flags.append(_flag(
            "dmarc_fail",
            Severity.LOW if forwarded else Severity.HIGH,
            6 if forwarded else 18,
            "DMARC failed: the visible sender could not be verified",
            "DMARC checks that the address you see matches the server or signature behind it. "
            "Here it does not.",
            "This is one of the strongest signs that the From address is forged.",
            "dmarc=fail",
        ))  # fmt: skip
    elif auth.dmarc in _NOT_CONFIRMED:
        flags.append(_flag(
            "dmarc_none", Severity.LOW, 5,
            "DMARC could not confirm the visible sender",
            "The sender's domain has no usable DMARC policy, the rule that protects its name "
            "from being forged.",
            "Without this rule, it is easier for others to send email using that name.",
            f"dmarc={auth.dmarc}",
        ))  # fmt: skip
    return flags


# --- reading the headers -----------------------------------------------------


def _plain(value: str) -> str:
    """Drop (comments) and defuse quoted text, where a sender could plant "; dmarc=pass"."""
    out: List[str] = []
    depth, quoted, escaped = 0, False, False
    for char in value[:MAX_HEADER_CHARS]:
        if escaped:
            escaped = False
            char = "_"
        elif char == "\\" and (quoted or depth):
            escaped = True
            continue
        elif char == '"' and not depth:
            quoted = not quoted
            continue
        elif char == "(" and not quoted:
            depth += 1
            out.append(" ")
            continue
        elif char == ")" and depth:
            depth -= 1
            continue
        if not depth:
            out.append("_" if quoted and char in " ;=" else char)
    return " ".join("".join(out).lower().split())


def _read_results(value: str) -> _Results:
    text = re.sub(r"(^|[ ;])(spf|dkim|dmarc|arc)(?:/1)? ?= ?", r"\1\2=", _plain(value))
    text = re.sub(r"^i ?= ?\d{1,3} ?; ?", "", text)  # ARC step number
    first = text.partition(";")[0].split()
    server = normalize_host(first[0]) if first and "=" not in first[0] else ""
    checks: List[_Result] = []
    for token in text.replace(";", " ").split():
        key, equals, content = token.partition("=")
        if not equals:
            continue
        if key in ("spf", "dkim", "dmarc", "arc"):
            checks.append(_Result(key, content, {}))
        elif checks:
            checks[-1].details.setdefault(key, content)
    return _Results(server, checks)


def _tags(value: str) -> Dict[str, str]:
    """Read "a=1; b=2" as used by DKIM-Signature and ARC-Seal."""
    tags: Dict[str, str] = {}
    for part in value[:MAX_HEADER_CHARS].split(";"):
        key, equals, content = part.partition("=")
        if equals:
            tags.setdefault(key.strip().lower(), content.strip().lower())
    return tags


def _domain_in(details: Dict[str, str], *keys: str) -> str:
    """The domain in the first of these details: "example.com", "@example.com", "a@example.com"."""
    found = next((details[k] for k in keys if details.get(k)), "")
    return normalize_host(found.rsplit("@", 1)[-1])


def _step(value: str) -> int:
    match = re.match(r"\s*i\s*=\s*(\d{1,3})\s*(?:;|$)", value, re.IGNORECASE)
    return int(match.group(1)) if match else 0


# --- forwarding (ARC) --------------------------------------------------------


def _forwarding(email: ParsedEmail, trusted: _Results) -> str:
    """Was this genuine mail that a mailing list or mailbox passed on?

    "proven": yes, by servers we trust. "likely": a valid chain says so, but by a server we do
    not know. "": no, or the claim is not worth anything.
    """
    sender = email.sender.domain
    if email.auth.arc != "pass" or not sender:
        return ""
    sealers: Dict[int, str] = {}
    for value in email.header_values("ARC-Seal")[:MAX_TRACE_HEADERS]:
        step = _step(value)
        if step in sealers:
            return ""
        sealers[step] = normalize_host(_tags(value).get("d", ""))
    if not sealers or sorted(sealers) != list(range(1, len(sealers) + 1)):
        return ""
    records = email.header_values("ARC-Authentication-Results")[:MAX_TRACE_HEADERS]
    original = [value for value in records if _step(value) == 1]
    if len(original) != 1 or not _confirms(_read_results(original[0]), sender):
        return ""
    # Every step matters: a later one could have replaced the whole message.
    if all(
        d in _TRUSTED_SEALERS or (d and trusted.server and same_organization(d, trusted.server))
        for d in sealers.values()
    ):
        return "proven"
    return "" if _claims_brand(email) else "likely"


def _confirms(results: _Results, sender: str) -> bool:
    """Did these checks pass for the visible sender, not just for some other domain?"""
    if any(c.method == "dmarc" and c.verdict == "fail" for c in results.checks):
        return False
    return any(
        c.verdict == "pass" and same_organization(_domain_in(c.details, *keys), sender)
        for method, keys in (
            ("dmarc", ("header.from",)),
            ("dkim", ("header.d", "header.i")),
            ("spf", ("smtp.mailfrom", "smtp.mail")),
        )
        for c in results.checks
        if c.method == method
    )


def _claims_brand(email: ParsedEmail) -> bool:
    domain = email.sender.domain
    if registrable_domain(domain) not in FREE_MAIL and is_known_official(domain):
        return True
    return bool(
        find_brand_in_name(email.sender.display_name, domain) or find_imitated_brand(domain)
    )


# --- who signed it -----------------------------------------------------------


def _dkim_misaligned(email: ParsedEmail, trusted: _Results) -> Optional[RedFlag]:
    auth, sender = email.auth, email.sender.domain
    # A failed or missing signature has its own flag, and proves nothing about who signed.
    if not sender or auth.dkim not in ("pass", None):
        return None
    signers = [
        _domain_in(c.details, "header.d", "header.i")
        for c in trusted.checks
        if c.method == "dkim" and c.verdict == "pass"
    ]
    if not any(signers):  # the server did not say whose signature passed
        values = email.header_values("DKIM-Signature")[:MAX_TRACE_HEADERS]
        signers = [normalize_host(_tags(value).get("d", "")) for value in values]
    signers = [s for s in signers if s]
    if not signers or any(same_organization(s, sender) for s in signers):
        return None

    brand = _claims_brand(email)
    if auth.dmarc == "pass":
        # The domain is confirmed, so a mailing service may sign. It matters only when the
        # name claims a brand that does not own that domain.
        brand = brand and not is_known_official(sender)
    # Small businesses without a DMARC policy often let a mailing service sign for them.
    if not brand and auth.dmarc != "fail":
        return None
    signer, domain = evidence(signers[0], 80), evidence(sender, 80)
    flag = _flag(
        "dkim_misaligned",
        Severity.MEDIUM if brand else Severity.LOW,
        10 if brand else 4,
        "The digital seal belongs to someone else",
        f"The email was signed by {signer}, not by {domain}, the sender you see.",
        "A valid signature only proves who signed the email. Scammers sign with their own "
        "domain while showing a name you trust. Mailing services can cause this too.",
        evidence(f"Signed by: {signers[0]}; From: {email.sender.email}"),
    )
    flag.params = {"signer": signer, "sender_domain": domain}
    return flag


# --- forged results ----------------------------------------------------------


def _is_hostname(host: str) -> bool:
    return "." in host and host.rsplit(".", 1)[-1][:1].isalpha()


def _servers_on_route(email: ParsedEmail) -> Dict[str, Set[str]]:
    """Registered domains of the servers that received ("by") and sent ("from") this email."""
    route: Dict[str, Set[str]] = {"by": set(), "from": set()}
    for hop in email.received[:MAX_TRACE_HEADERS]:
        match = re.search(r"\bby\s+([^\s;()]{1,255})", hop.raw[:MAX_HEADER_CHARS], re.IGNORECASE)
        by = normalize_host(match.group(1)) if match else ""
        for kind, host in (("by", by), ("from", hop.reverse_dns)):
            if _is_hostname(host):
                route[kind].add(registrable_domain(host))
    return route


def _conflict(email: ParsedEmail, results: List[_Results], forwarded: bool) -> Optional[RedFlag]:
    if not results:
        return None
    top, sender = results[0], email.sender.domain
    route = _servers_on_route(email)

    def off_route(host: str) -> bool:
        known = route["by"] | route["from"]
        return bool(_is_hostname(host) and route["by"]) and registrable_domain(host) not in known

    suspect = None
    if (
        # Results in the sender's own name, though none of its servers handled the email.
        sender
        and same_organization(top.server, sender)
        and off_route(top.server)
        and any(c.verdict == "pass" for c in top.checks)
    ):
        suspect = 0
    elif not forwarded and top.verdict("dmarc") != "pass":
        for index, lower in enumerate(results[1:], 1):
            # DKIM is left out: mailing lists break signatures that were valid before.
            contradicts = any(
                lower.verdict(m) == "pass" and top.verdict(m) in ("fail", "hardfail", "softfail")
                for m in ("spf", "dmarc")
            )
            # After forwarding, an earlier server may honestly have seen a pass. Then that
            # server is on the delivery route. A forged header usually names one that is not.
            same_server = bool(top.server) and lower.server == top.server
            if contradicts and (same_server or off_route(lower.server)):
                suspect = index
                break
    if suspect is None:
        return None
    flag = _flag(
        "auth_headers_conflict",
        Severity.MEDIUM,
        12,
        "Identity check results look forged",
        "This email carries identity check results that do not fit the rest of its delivery "
        "record.",
        "Scammers can add a fake note saying the email passed its checks. Only the note from "
        "your own mail provider counts.",
        "",
    )
    values = email.header_values("Authentication-Results")
    flag.evidence = [evidence(values[i]) for i in sorted({0, suspect})]
    return flag
