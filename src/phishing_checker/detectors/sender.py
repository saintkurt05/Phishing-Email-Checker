"""Who does the email claim to be from, and do the technical headers agree?"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Dict, List, Optional

from ..domains import (
    FREE_MAIL,
    find_brand_in_name,
    find_imitated_brand,
    is_known_official,
    is_official,
    registrable_domain,
    same_organization,
)
from ..models import Category, ParsedEmail, ReceivedHop, RedFlag, Severity
from ..textutil import evidence

_EMAIL = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")
_HOSTNAME = re.compile(r"^(?:[\w-]+\.)+[a-z][a-z0-9-]+$")
_INTERNAL = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
              "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10")
]  # fmt: skip

MAX_HOPS = 100
CLOCK_ERROR = timedelta(hours=1)
# Servers keep retrying a delayed email for about 5 days before they give up.
LONGEST_QUEUE = timedelta(days=6)
WRONG_TIME_ZONE = timedelta(days=1)


def check_sender(email: ParsedEmail) -> List[RedFlag]:
    if not email.sender.domain:
        return [_missing_sender(email)] + _check_route(email)
    found = [
        _brand_in_name(email),
        _address_in_name(email),
        _lookalike_domain(email),
        _reply_to(email),
        _return_path(email),
    ]
    return [f for f in found if f] + _check_route(email)


def _flag(
    id: str, severity: Severity, points: int, title: str, explanation: str, why: str,
    items: List[str], params: Optional[Dict[str, str]] = None,
) -> RedFlag:  # fmt: skip
    return RedFlag(
        id, Category.SENDER, severity, title, explanation, why, points,
        [evidence(i) for i in items], params=params or {},
    )  # fmt: skip


def _missing_sender(email: ParsedEmail) -> RedFlag:
    return _flag(
        "missing_sender", Severity.MEDIUM, 25,
        "No valid sender address",
        "This file does not say which address the email came from. It may be damaged, "
        "incomplete, or not an email at all.",
        "Every normal email has a sender address. Without one, nobody can tell who wrote it.",
        [f"From: {email.sender.display_name or email.sender.email or '(empty)'}"],
    )  # fmt: skip


def _brand_in_name(email: ParsedEmail) -> Optional[RedFlag]:
    sender = email.sender
    brand = find_brand_in_name(sender.display_name, sender.domain)
    if not brand:
        return None
    label, domain = brand.label, evidence(sender.domain, 80)
    name = evidence(sender.display_name, 80)
    free_mail = registrable_domain(sender.domain) in FREE_MAIL
    # Apple owns icloud.com, but anyone can have an address there.
    shared = free_mail and not sender.email.lower().startswith(("noreply@", "no-reply@"))
    if is_official(sender.domain, brand) and not shared:
        return None
    if free_mail:  # replaces display_name_spoof: it is the same fact, only clearer
        return _flag(
            "brand_from_free_mail", Severity.HIGH, 28,
            f"Sender name says {label}, but this is a free personal email address",
            f"The email came from an address at {domain}, a free service where anyone can open "
            f"an account. Nothing shows that {label} sent it.",
            "Companies send email from their own domain. Scammers use free accounts because "
            "they cost nothing and pass the technical checks.",
            [f"From: {sender.display_name} <{sender.email}>"],
            {"brand": label, "domain": domain},
        )  # fmt: skip
    return _flag(
        "display_name_spoof", Severity.HIGH, 25,
        f"Sender name says {label}, but the address does not belong to {label}",
        f'The name shown is "{name}", but the email really came from an address at {domain}.',
        "Anyone can type any name as the sender. Phones often show only the name, so scammers "
        "count on you not checking the address behind it.",
        [f"From: {sender.display_name} <{sender.email}>"],
        {"brand": label, "name": name, "domain": domain},
    )  # fmt: skip


def _address_in_name(email: ParsedEmail) -> Optional[RedFlag]:
    match = _EMAIL.search(email.sender.display_name)
    if not match or same_organization(match.group(1), email.sender.domain):
        return None
    shown, address = evidence(match.group(), 80), evidence(email.sender.email, 80)
    return _flag(
        "display_name_email_mismatch", Severity.HIGH, 20,
        "Sender name shows a different email address",
        f"The sender name contains the address {shown}, but the email was sent from {address}.",
        "Putting a trusted address in the name is a trick to make the real address easy to miss.",
        [f"From: {email.sender.display_name} <{email.sender.email}>"],
        {"shown": shown, "address": address},
    )  # fmt: skip


def _lookalike_domain(email: ParsedEmail) -> Optional[RedFlag]:
    brand = find_imitated_brand(email.sender.domain)
    if not brand:
        return None
    domain = evidence(email.sender.domain, 80)
    return _flag(
        "lookalike_sender_domain", Severity.HIGH, 20,
        f"Sender address imitates {brand.label}",
        f"The part after the @ is {domain}. It looks related to "
        f"{brand.label}, but it is not on our list of domains {brand.label} uses.",
        "Scammers register addresses that look close to a real company's, hoping you read "
        "them quickly.",
        [f"Sender domain: {email.sender.domain}"],
        {"brand": brand.label, "domain": domain},
    )  # fmt: skip


def _reply_to(email: ParsedEmail) -> Optional[RedFlag]:
    reply = email.reply_to.domain
    if not reply or same_organization(reply, email.sender.domain):
        return None
    to_free_mail = reply in FREE_MAIL and registrable_domain(email.sender.domain) not in FREE_MAIL
    address = evidence(email.reply_to.email, 80)
    return _flag(
        "reply_to_mismatch",
        Severity.HIGH if to_free_mail else Severity.MEDIUM,
        18 if to_free_mail else 12,
        "Replies go to a different address",
        f"If you reply, your message goes to {address}, not to the sender you see.",
        "Scammers show a trusted sender but collect the replies in a mailbox they control. "
        "Some real companies do use a separate reply address, so weigh this with the other signs.",
        [f"From: {email.sender.email}", f"Reply-To: {email.reply_to.email}"],
        {"address": address},
    )


def _return_path(email: ParsedEmail) -> Optional[RedFlag]:
    bounce = email.return_path.domain
    # Real companies often send through a mailing service. DMARC pass means that was approved.
    if not bounce or email.auth.dmarc == "pass" or same_organization(bounce, email.sender.domain):
        return None
    domain, sender_domain = evidence(bounce, 80), evidence(email.sender.domain, 80)
    return _flag(
        "return_path_mismatch", Severity.LOW, 8,
        "Hidden return address does not match the sender",
        f"Undelivered mail goes back to {domain}, while the sender claims to be {sender_domain}.",
        "The return address often reveals who really sent the email. Mailing services can "
        "cause this too, but here nothing confirms that the sender approved it.",
        [f"From: {email.sender.email}", f"Return-Path: {email.return_path.email}"],
        {"domain": domain, "sender_domain": sender_domain},
    )  # fmt: skip


# --- delivery route ----------------------------------------------------------


def _is_outside_server(hop: ReceivedHop) -> bool:
    if re.search(r"\bwith (?:e?smtps?a|esmtpsa|https?)\b", hop.raw, re.IGNORECASE):
        return False  # a person handing mail to their own provider, not a mail server
    try:
        ip = ipaddress.ip_address(hop.ip)
    except ValueError:
        return False
    return not any(ip.version == net.version and ip in net for net in _INTERNAL)


def _check_route(email: ParsedEmail) -> List[RedFlag]:
    flags: List[RedFlag] = []
    hops = email.received[:MAX_HOPS]
    outside = [h for h in hops if _is_outside_server(h)]

    unnamed = [h for h in outside if not _HOSTNAME.match(h.reverse_dns)]
    if unnamed:
        ip = evidence(unnamed[0].ip, 60)
        flags.append(_flag(
            "received_no_reverse_dns", Severity.LOW, 6,
            "Sent through a server with no registered name",
            "One of the servers that carried this email has no public name, only a number "
            f"({ip}).",
            "Company mail servers are normally registered under a name. Hacked computers and "
            "throwaway servers often are not.",
            [h.raw for h in unnamed[:3]],
            {"ip": ip},
        ))  # fmt: skip

    lying = [
        h for h in outside
        if _HOSTNAME.match(h.helo) and _HOSTNAME.match(h.reverse_dns)
        and not same_organization(h.helo, h.reverse_dns)
    ]  # fmt: skip
    if lying:
        claimed, actual = evidence(lying[0].helo, 80), evidence(lying[0].reverse_dns, 80)
        impersonates = any(
            is_known_official(h.helo) or same_organization(h.helo, email.sender.domain)
            for h in lying
        )
        flags.append(_flag(
            "received_helo_mismatch",
            Severity.MEDIUM if impersonates else Severity.LOW,
            12 if impersonates else 6,
            "A mail server gave a name that does not match its real one",
            f"The server introduced itself as {claimed}, but its registered name is {actual}.",
            "A server can claim any name, but its registered name is harder to fake. A mismatch "
            "can mean someone is posing as another company's mail server.",
            [h.raw for h in lying[:3]],
            {"claimed": claimed, "actual": actual},
        ))  # fmt: skip

    timing = _delivery_times(hops, email.date)
    return flags + ([timing] if timing else [])


def _delivery_times(hops: List[ReceivedHop], date_header: str) -> Optional[RedFlag]:
    """One flag at most: a single wrong clock can cause both a backwards step and a gap."""
    stamped = [(h.timestamp, h.raw) for h in hops if h.timestamp]
    if not stamped:
        return None
    earliest = stamped[0]  # among the newer hops seen so far
    for older in stamped[1:]:
        if older[0] - earliest[0] > CLOCK_ERROR:
            return _flag(
                "received_time_anomaly", Severity.LOW, 6,
                "Delivery times run backwards",
                "One server says it passed the email on before the previous server had it.",
                "Scammers sometimes add fake delivery records to hide where an email started. "
                "A server with a wrong clock can also cause this.",
                [older[1], earliest[1]],
            )  # fmt: skip
        earliest = min(earliest, older, key=lambda stamp: stamp[0])

    gap: List[str] = []
    for newer, older in zip(stamped, stamped[1:]):
        if newer[0] - older[0] > LONGEST_QUEUE:
            gap = [older[1], newer[1]]
            break
    written = _parse_date(date_header)
    if written and not gap:
        first, last = stamped[-1], stamped[0]
        if first[0] - written > LONGEST_QUEUE:
            gap = [f"Date: {date_header}", first[1]]
        elif written - last[0] > WRONG_TIME_ZONE:
            gap = [f"Date: {date_header}", last[1]]
    if not gap:
        return None
    return _flag(
        "received_time_gap", Severity.LOW, 4,
        "The dates in this email are days apart",
        "The date on the email and the times recorded by the servers that carried it do not "
        "fit together.",
        "Email normally arrives within minutes, and servers give up after about five days. A "
        "bigger gap can mean a date was faked. A wrong clock or a held message can also cause it.",
        gap,
    )  # fmt: skip


def _parse_date(value: str) -> Optional[datetime]:
    try:
        date = parsedate_to_datetime(value)
        return date if date.tzinfo else date.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
