from typing import Any

import pytest
from factories import scan_body, sender

from app.schemas import ScanRequest, ScanResponse
from app.services.scoring import scan_email, verdict_for


def scan(**overrides: Any) -> ScanResponse:
    return scan_email(ScanRequest.model_validate(scan_body(**overrides)))


def codes(result: ScanResponse) -> set[str]:
    return {reason.code for reason in result.reasons}


def link(url: str, text: str = "") -> dict[str, str]:
    return {"url": url, "text": text}


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0, "low_risk"),
        (29, "low_risk"),
        (30, "suspicious"),
        (69, "suspicious"),
        (70, "malicious"),
        (100, "malicious"),
    ],
)
def test_verdict_bands(score: int, expected: str) -> None:
    assert verdict_for(score) == expected


def test_normal_message_has_no_reasons() -> None:
    result = scan(
        reply_to_domain="support.example.org",
        urls=[link("https://docs.example.org/invoice.pdf", "invoice.pdf")],
        attachments=[{"filename": "report.pdf"}],
    )

    assert (result.score, result.verdict, result.reasons, result.partial) == (
        0,
        "low_risk",
        [],
        False,
    )


@pytest.mark.parametrize(
    ("overrides", "code"),
    [
        ({"authentication": {"spf": "softfail"}}, "spf_softfail"),
        ({"reply_to_domain": "example.net"}, "reply_to_mismatch"),
        ({"sender": sender("paypa1.com")}, "sender_brand_lookalike"),
        ({"sender": sender("paypal-security.com")}, "sender_brand_in_domain"),
        ({"sender": sender("xn--pypal-4ve.com")}, "sender_punycode"),
        ({"sender": sender(name="PayPal Support")}, "sender_name_impersonation"),
        ({"sender": sender(name="ceo@bigcorp.com")}, "sender_name_address_mismatch"),
        ({"urls": [link("https://evil.net/a", "www.paypal.com")]}, "link_destination_mismatch"),
        (
            {"urls": [link("https://paypal.com.evil.io", "HTTPS://paypal.com")]},
            "link_destination_mismatch",
        ),
        ({"urls": [link("http://192.0.2.7/x")]}, "link_ip_literal"),
        ({"urls": [link("https://bit.ly/abc")]}, "link_shortener"),
        ({"urls": [link("javascript:alert(1)")]}, "link_script"),
        ({"urls": [link("https://paypal.com@evil.net/")]}, "link_userinfo"),
        ({"urls": [link("https://xn--pypal-4ve.com/")]}, "link_punycode"),
        ({"urls": [link("https://promo.example.zip/")]}, "link_risky_tld"),
        ({"attachments": [{"filename": "invoice.PDF.exe"}]}, "attachment_disguised"),
        ({"attachments": [{"filename": "login.html"}]}, "attachment_executable"),
        ({"attachments": [{"filename": "disk.iso"}]}, "attachment_executable"),
        ({"attachments": [{"filename": "open.lnk"}]}, "attachment_executable"),
        ({"attachments": [{"filename": "report.xlsm"}]}, "attachment_macro_enabled"),
        ({"attachments": [{"filename": "files.zip"}]}, "attachment_archive"),
        ({"subject": "URGENT: action required"}, "urgency"),
        ({"body_text": "Please verify your account today"}, "credential_request"),
        ({"body_text": "Buy gift cards and send me the codes"}, "payment_request"),
    ],
)
def test_each_signal_is_detected(overrides: dict[str, Any], code: str) -> None:
    assert code in codes(scan(**overrides))


@pytest.mark.parametrize("name", ["Amazon Lee", "Apple Cohen", "Google Fan Club"])
def test_person_sharing_a_brand_name_is_not_flagged(name: str) -> None:
    assert scan(sender=sender(name=name)).reasons == []


def test_real_brand_domain_is_not_flagged() -> None:
    assert scan(sender=sender("paypal.com", "PayPal Support", "service")).reasons == []


def test_unreadable_link_marks_the_scan_partial_instead_of_failing() -> None:
    result = scan(urls=[link("http://[broken"), link("http://192.0.2.7/")])

    assert result.partial is True
    assert codes(result) == {"link_ip_literal"}


def test_underscore_host_is_still_checked() -> None:
    result = scan(urls=[link("https://my_host.evil.net/", "paypal.com")])

    assert codes(result) == {"link_destination_mismatch"}


def test_addon_reported_gaps_keep_the_partial_flag() -> None:
    assert scan(partial=True).partial is True


def test_category_cap_limits_the_points() -> None:
    result = scan(authentication={"dmarc": "fail", "spf": "fail", "dkim": "fail"})

    assert result.score == 40


def test_score_stops_at_100_and_matches_the_reasons() -> None:
    result = scan(
        sender=sender("paypa1.com"),
        reply_to_domain="example.net",
        authentication={"dmarc": "fail", "spf": "fail"},
        urls=[link("http://192.0.2.7/", "paypal.com")],
        attachments=[{"filename": "invoice.pdf.exe"}],
        subject="Urgent: verify your account",
    )

    assert (result.score, result.verdict) == (100, "malicious")
    assert sum(reason.points for reason in result.reasons) == 100
