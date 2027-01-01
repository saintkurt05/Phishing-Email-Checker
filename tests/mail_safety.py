"""Finds every host an email mentions, so tests can prove the stored emails are harmless."""

from __future__ import annotations

import email
import email.policy
import ipaddress
import re
from email.message import EmailMessage
from email.utils import getaddresses
from pathlib import Path
from typing import Set
from urllib.parse import urlsplit

SAFE_NAMES = ("invalid", "example.com", "example.org", "example.net")
SAFE_NETWORKS = [
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
]
SCRIPT = re.compile(r"<script\b.*?</script>", re.I | re.S)
ANCHOR = re.compile(r"<a\b[^>]*>.*?</a>", re.I | re.S)
HREF = re.compile(r"""\b(?:href|src|action)\s*=\s*["']?([^"'\s>]+)""", re.I)
URL = re.compile(r"""\bhttps?://[^\s"'<>]+""", re.I)
IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
EMAIL = re.compile(r"[\w.+-]+@([\w.-]+\w)")
ADDRESS_HEADERS = ("From", "To", "Cc", "Reply-To", "Return-Path", "Sender")


def is_safe_host(host: str) -> bool:
    if IPV4.fullmatch(host):
        return any(ipaddress.ip_address(host) in net for net in SAFE_NETWORKS)
    return any(host == name or host.endswith("." + name) for name in SAFE_NAMES)


def load(path: Path) -> EmailMessage:
    message = email.message_from_bytes(path.read_bytes(), policy=email.policy.default)
    assert isinstance(message, EmailMessage)
    return message


def link_targets(message: EmailMessage) -> Set[str]:
    """Every address in the body. A real brand address shown only as link text is left out."""
    targets: Set[str] = set()
    for part in message.walk():
        if part.get_content_maintype() != "text":
            continue
        body = part.get_content()
        body = body.decode("utf-8") if isinstance(body, bytes) else body
        targets.update(
            t
            for t in HREF.findall(SCRIPT.sub(" ", body))
            if not t.startswith(("cid:", "#", "mailto:"))
        )
        targets.update(URL.findall(ANCHOR.sub(" ", body)))
    return targets


def header_hosts(message: EmailMessage) -> Set[str]:
    hosts: Set[str] = set()
    for header in ADDRESS_HEADERS:
        for _, address in getaddresses([str(v) for v in message.get_all(header, [])]):
            hosts.add(address.rpartition("@")[2])
    for _, value in message.items():
        hosts.update(EMAIL.findall(str(value)))
        hosts.update(IPV4.findall(str(value)))
        hosts.update(urlsplit(url).hostname or url for url in URL.findall(str(value)))
    for hop in message.get_all("Received", []):
        hosts.update(re.findall(r"\b(?:from|by)\s+(\S+)", str(hop)))
        hosts.update(h for h in re.findall(r"\((\S+)\s+\[", str(hop)) if h != "unknown")
    for result in message.get_all("Authentication-Results", []):
        hosts.add(str(result).split(";")[0].strip())
        hosts.update(re.findall(r"(?:smtp\.mailfrom|header\.\w+)=(?:\S+@)?([\w.-]+)", str(result)))
    for seal in message.get_all("ARC-Seal", []):
        hosts.update(re.findall(r"\bd=([\w.-]+)", str(seal)))
    return hosts


def body_hosts(message: EmailMessage) -> Set[str]:
    hosts = {urlsplit(url).hostname or url for url in link_targets(message)}
    for part in message.walk():
        if part.get_content_maintype() == "text":
            body = part.get_content()
            body = body.decode("utf-8") if isinstance(body, bytes) else body
            hosts.update(EMAIL.findall(body))
            hosts.update(IPV4.findall(body))
    return hosts
