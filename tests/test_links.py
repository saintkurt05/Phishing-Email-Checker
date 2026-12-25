from __future__ import annotations

import pytest


def _anchor(href: str, text: str = "Open") -> dict:
    return {"text": None, "html": f'<p>Hi Sample Reader</p><a href="{href}">{text}</a>'}


def test_link_text_mismatch(analyze):
    report = analyze(**_anchor("https://other.example.net/x", "https://www.gcash.com/verify"))
    assert report.has_flag("link_text_mismatch")
    assert report.email.links[0].suspicious


@pytest.mark.parametrize(
    "href, text",
    [
        ("https://shop.example.com/a", "https://shop.example.com"),
        ("https://www.example.com/a", "example.com"),
        ("https://shop.example.com/a", "Read our guide"),
        ("https://shop.example.com/a", "Version 2.0 is here"),
        ("https://shop.example.com/a", "report.pdf"),
    ],
)
def test_honest_link_text(flag_ids, href, text):
    assert flag_ids(**_anchor(href, text)) == {}


@pytest.mark.parametrize(
    "host",
    [
        "gcash-verify.invalid",
        "gca5h.invalid",
        "gcassh.invalid",
        "gcash.com.login.invalid",
        "bdo-online.invalid",
        "maya-promo.invalid",
        "lbc-parcel.invalid",
    ],
)
def test_lookalike_domain(flag_ids, host):
    assert "lookalike_domain" in flag_ids(text=f"See https://{host}/x")


@pytest.mark.parametrize(
    "host",
    [
        "gcash.com",
        "www.gcash.com",
        "help.gcash.com",
        "online.bdo.com.ph",
        "www.bpi.com.ph",
        "www.maya.ph",
        "mayan.example.com",
        "mayantours.example.com",
        "subir.example.org",
        "shop.example.com",
    ],
)
def test_official_and_unrelated_domains_are_clean(flag_ids, host):
    assert flag_ids(text=f"See https://{host}/x") == {}


@pytest.mark.parametrize("url", ["http://192.0.2.44/login", "https://198.51.100.3:8443/x"])
def test_ip_url(flag_ids, url):
    assert "ip_url" in flag_ids(text=f"See {url}")


@pytest.mark.parametrize("host", ["page.invalid", "page.test", "sample.xyz"])
def test_suspicious_tld(flag_ids, host):
    assert "suspicious_tld" in flag_ids(text=f"See https://{host}/x")


def test_url_shortener(flag_ids):
    assert "url_shortener" in flag_ids(text="See https://bit.ly/sample")
    assert "url_shortener" not in flag_ids(text="See https://rabbit.lynx.example.com/a")


def test_userinfo_url(analyze):
    report = analyze(**_anchor("https://www.bdo.com.ph@other.invalid/x"))
    assert report.has_flag("userinfo_url")
    assert report.email.links[0].domain == "other.invalid"


def test_at_sign_in_path_is_not_userinfo(flag_ids):
    assert flag_ids(text="See https://shop.example.com/@profile") == {}


def test_punycode_url(flag_ids):
    assert "punycode_url" in flag_ids(text="See https://xn--gcsh-5na.invalid/x")


def test_insecure_http(flag_ids):
    assert "insecure_http" in flag_ids(text="See http://shop.example.com/x")
    assert "insecure_http" not in flag_ids(text="See https://shop.example.com/x")


@pytest.mark.parametrize("href", ["javascript:void(0)", "data:text/plain,hello", "JavaScript:void(0)"])
def test_dangerous_scheme(flag_ids, href):
    assert "dangerous_scheme" in flag_ids(**_anchor(href))


@pytest.mark.parametrize("href", ["mailto:help@example.com", "tel:000", "#top"])
def test_ordinary_non_web_links(flag_ids, href):
    assert flag_ids(**_anchor(href)) == {}


def test_repeated_problem_gives_one_flag_with_grouped_evidence(analyze):
    report = analyze(text="http://192.0.2.1/a and http://192.0.2.2/b")
    flags = [f for f in report.flags if f.id == "ip_url"]
    assert len(flags) == 1
    assert len(flags[0].evidence) == 2
