"""Who does the email claim to be from, and do the technical headers agree?"""

from __future__ import annotations

import ipaddress
import re
from datetime import timedelta
from typing import List, Optional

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
    items: List[str],
) -> RedFlag:  # fmt: skip
    return RedFlag(
        id, Category.SENDER, severity, title, explanation, why, points,
        [evidence(i) for i in items],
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
    brand = find_brand_in_name(email.sender.display_name, email.sender.domain)
    if not brand or is_official(email.sender.domain, brand):
        return None
    return _flag(
        "display_name_spoof", Severity.HIGH, 25,
        f"Sender name says {brand.label}, but the address does not belong to {brand.label}",
        f'The name shown is "{evidence(email.sender.display_name, 80)}", but the email really '
        f"came from an address at {evidence(email.sender.domain, 80)}.",
        "Anyone can type any name as the sender. Phones often show only the name, so scammers "
        "count on you not checking the address behind it.",
        [f"From: {email.sender.display_name} <{email.sender.email}>"],
    )  # fmt: skip


def _address_in_name(email: ParsedEmail) -> Optional[RedFlag]:
    match = _EMAIL.search(email.sender.display_name)
    if not match or same_organization(match.group(1), email.sender.domain):
        return None
    return _flag(
        "display_name_email_mismatch", Severity.HIGH, 20,
        "Sender name shows a different email address",
        f"The sender name contains the address {evidence(match.group(), 80)}, but the email "
        f"was sent from {evidence(email.sender.email, 80)}.",
        "Putting a trusted address in the name is a trick to make the real address easy to miss.",
        [f"From: {email.sender.display_name} <{email.sender.email}>"],
    )  # fmt: skip


def _lookalike_domain(email: ParsedEmail) -> Optional[RedFlag]:
    brand = find_imitated_brand(email.sender.domain)
    if not brand:
        return None
    return _flag(
        "lookalike_sender_domain", Severity.HIGH, 20,
        f"Sender address imitates {brand.label}",
        f"The part after the @ is {evidence(email.sender.domain, 80)}. It looks related to "
        f"{brand.label}, but it is not on our list of domains {brand.label} uses.",
        "Scammers register addresses that look close to a real company's, hoping you read "
        "them quickly.",
        [f"Sender domain: {email.sender.domain}"],
    )  # fmt: skip


def _reply_to(email: ParsedEmail) -> Optional[RedFlag]:
    reply = email.reply_to.domain
    if not reply or same_organization(reply, email.sender.domain):
        return None
    to_free_mail = reply in FREE_MAIL and registrable_domain(email.sender.domain) not in FREE_MAIL
    return _flag(
        "reply_to_mismatch",
        Severity.HIGH if to_free_mail else Severity.MEDIUM,
        18 if to_free_mail else 12,
        "Replies go to a different address",
        f"If you reply, your message goes to {evidence(email.reply_to.email, 80)}, not to the "
        "sender you see.",
        "Scammers show a trusted sender but collect the replies in a mailbox they control. "
        "Some real companies do use a separate reply address, so weigh this with the other signs.",
        [f"From: {email.sender.email}", f"Reply-To: {email.reply_to.email}"],
    )


def _return_path(email: ParsedEmail) -> Optional[RedFlag]:
    bounce = email.return_path.domain
    # Real companies often send through a mailing service. DMARC pass means that was approved.
    if not bounce or email.auth.dmarc == "pass" or same_organization(bounce, email.sender.domain):
        return None
    return _flag(
        "return_path_mismatch", Severity.LOW, 8,
        "Hidden return address does not match the sender",
        f"Undelivered mail goes back to {evidence(bounce, 80)}, while the sender claims to be "
        f"{evidence(email.sender.domain, 80)}.",
        "The return address often reveals who really sent the email. Mailing services can "
        "cause this too, but here nothing confirms that the sender approved it.",
        [f"From: {email.sender.email}", f"Return-Path: {email.return_path.email}"],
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
    outside = [h for h in email.received if _is_outside_server(h)]

    unnamed = [h for h in outside if not _HOSTNAME.match(h.reverse_dns)]
    if unnamed:
        flags.append(_flag(
            "received_no_reverse_dns", Severity.LOW, 6,
            "Sent through a server with no registered name",
            "One of the servers that carried this email has no public name, only a number "
            f"({evidence(unnamed[0].ip, 60)}).",
            "Company mail servers are normally registered under a name. Hacked computers and "
            "throwaway servers often are not.",
            [h.raw for h in unnamed[:3]],
        ))  # fmt: skip

    lying = [
        h for h in outside
        if _HOSTNAME.match(h.helo) and _HOSTNAME.match(h.reverse_dns)
        and not same_organization(h.helo, h.reverse_dns)
    ]  # fmt: skip
    if lying:
        hop = lying[0]
        impersonates = any(
            is_known_official(h.helo) or same_organization(h.helo, email.sender.domain)
            for h in lying
        )
        flags.append(_flag(
            "received_helo_mismatch",
            Severity.MEDIUM if impersonates else Severity.LOW,
            12 if impersonates else 6,
            "A mail server gave a name that does not match its real one",
            f"The server introduced itself as {evidence(hop.helo, 80)}, but its registered name "
            f"is {evidence(hop.reverse_dns, 80)}.",
            "A server can claim any name, but its registered name is harder to fake. A mismatch "
            "can mean someone is posing as another company's mail server.",
            [h.raw for h in lying[:3]],
        ))  # fmt: skip

    stamped = [h for h in email.received if h.timestamp]
    for newer, older in zip(stamped, stamped[1:]):
        if newer.timestamp and older.timestamp and (
            older.timestamp - newer.timestamp > timedelta(hours=1)
        ):
            flags.append(_flag(
                "received_time_anomaly", Severity.LOW, 6,
                "Delivery times run backwards",
                "One server says it passed the email on before the previous server had it.",
                "Scammers sometimes add fake delivery records to hide where an email started. "
                "A server with a wrong clock can also cause this.",
                [older.raw, newer.raw],
            ))  # fmt: skip
            break
    return flags
