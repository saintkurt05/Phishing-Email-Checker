from __future__ import annotations

import pytest

ALL_PASS = {"spf": "pass", "dkim": "pass", "dmarc": "pass"}


def _header(**verdicts: str) -> str:
    merged = {**ALL_PASS, **verdicts}
    return "mx.example.com; " + "; ".join(f"{k}={v}" for k, v in merged.items())


@pytest.mark.parametrize(
    "check, verdict, flag",
    [
        ("spf", "fail", "spf_fail"),
        ("spf", "softfail", "spf_softfail"),
        ("spf", "none", "spf_none"),
        ("dkim", "fail", "dkim_fail"),
        ("dkim", "none", "dkim_none"),
        ("dmarc", "fail", "dmarc_fail"),
        ("dmarc", "none", "dmarc_none"),
    ],
)
def test_each_verdict_raises_only_its_own_flag(analyze, check, verdict, flag):
    report = analyze(auth=[_header(**{check: verdict})])
    assert [f.id for f in report.flags] == [flag]
    assert getattr(report.email.auth, check) == verdict


def test_all_pass_is_clean(analyze):
    report = analyze()
    assert report.flags == []
    assert report.email.auth.to_dict() == {**ALL_PASS, "header_present": True}


def test_missing_header(analyze):
    report = analyze(auth=[])
    assert [f.id for f in report.flags] == ["auth_missing"]
    assert report.email.auth.header_present is False
    assert report.email.auth.spf is None


def test_only_the_topmost_header_is_trusted(flag_ids):
    """A scammer can add a fake 'pass' header below the one your mail server writes."""
    found = flag_ids(auth=[_header(spf="fail", dkim="fail", dmarc="fail"), _header()])
    assert {"spf_fail", "dkim_fail", "dmarc_fail"} <= set(found)
    assert flag_ids(auth=[_header(), _header(spf="fail")]) == {}


def test_verdicts_are_case_insensitive(flag_ids):
    assert "spf_fail" in flag_ids(auth=["mx.example.com; SPF=FAIL; DKIM=Pass; DMARC=Pass"])


def test_folded_header(flag_ids):
    found = flag_ids(auth=["mx.example.com;\n\tspf=fail smtp.mailfrom=x.invalid;\n\tdkim=pass;\n\tdmarc=fail"])
    assert {"spf_fail", "dmarc_fail"} <= set(found)
    assert "dkim_fail" not in found
