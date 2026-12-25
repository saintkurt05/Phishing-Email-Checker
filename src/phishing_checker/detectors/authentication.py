"""Did the email pass the identity checks (SPF, DKIM, DMARC) run by the receiving server?"""

from __future__ import annotations

from typing import List

from ..models import Category, ParsedEmail, RedFlag, Severity

_NOT_CONFIRMED = {"none", "neutral", "temperror", "permerror", "unknown", "policy"}


def _flag(
    id: str, severity: Severity, points: int, title: str, explanation: str, why: str, item: str
) -> RedFlag:
    return RedFlag(id, Category.AUTHENTICATION, severity, title, explanation, why, points, [item])


def check_authentication(email: ParsedEmail) -> List[RedFlag]:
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
    passed_overall = auth.dmarc == "pass"

    if auth.spf in ("fail", "hardfail"):
        flags.append(_flag(
            "spf_fail",
            Severity.LOW if passed_overall else Severity.HIGH,
            4 if passed_overall else 12,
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
            Severity.LOW if passed_overall else Severity.MEDIUM,
            3 if passed_overall else 8,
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
            Severity.LOW if passed_overall else Severity.HIGH,
            4 if passed_overall else 12,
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
            "dmarc_fail", Severity.HIGH, 18,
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
