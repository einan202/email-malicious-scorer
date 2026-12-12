import pytest

from app.schemas import ScanRequest
from app.services.scoring import scan_email, verdict_for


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


def test_normal_message_and_missing_authentication_are_neutral() -> None:
    evidence = ScanRequest.model_validate(
        {
            "sender_domain": "mail.example.org",
            "reply_to_domain": "support.example.org",
            "attachments": [{"filename": "backup.tar.gz"}],
            "links": [{"target_host": "docs.example.org"}],
        }
    )

    result = scan_email(evidence)

    assert result.score == 0
    assert result.verdict == "low_risk"
    assert result.reasons == []


def test_authentication_cap_limits_the_sum_of_explained_points() -> None:
    evidence = ScanRequest.model_validate(
        {
            "sender_domain": "example.org",
            "authentication": {"dmarc": "fail", "spf": "fail", "dkim": "fail"},
        }
    )

    result = scan_email(evidence)

    assert result.score == 40
    assert [(reason.code, reason.points) for reason in result.reasons] == [
        ("dmarc_failed", 30),
        ("spf_failed", 10),
    ]


@pytest.mark.parametrize(
    ("payload", "expected_codes", "expected_score"),
    [
        ({"sender_domain": "paypa1.com"}, {"sender_brand_lookalike"}, 25),
        ({"reply_to_domain": "other.co.uk"}, {"reply_to_mismatch"}, 15),
        ({"links": [{"target_host": "192.0.2.7"}]}, {"link_ip_literal"}, 20),
        ({"links": [{"target_host": "bit.ly"}] * 3}, {"link_shortener"}, 5),
        (
            {"links": [{"displayed_host": "alice.github.io", "target_host": "bob.github.io"}]},
            {"link_destination_mismatch"},
            30,
        ),
        ({"attachments": [{"filename": "invoice.PDF.exe"}]}, {"attachment_disguised"}, 35),
        (
            {"attachments": [{"filename": "note.bin", "media_type": "application/x-dosexec"}]},
            {"attachment_executable"},
            35,
        ),
        ({"attachments": [{"filename": "report.xlsm"}]}, {"attachment_macro_enabled"}, 20),
        ({"wording_signals": ["urgency", "urgency"]}, {"urgency"}, 5),
        ({"wording_signals": ["credential_request"]}, {"credential_request"}, 5),
    ],
)
def test_local_signals(payload: dict, expected_codes: set[str], expected_score: int) -> None:
    evidence = ScanRequest.model_validate({"sender_domain": "example.co.uk", **payload})

    result = scan_email(evidence)

    assert {reason.code for reason in result.reasons} == expected_codes
    assert result.score == expected_score


def test_combined_signal_score_and_explanations_stop_at_100() -> None:
    evidence = ScanRequest.model_validate(
        {
            "sender_domain": "paypa1.com",
            "reply_to_domain": "example.net",
            "authentication": {"dmarc": "fail", "spf": "fail"},
            "links": [{"displayed_host": "example.org", "target_host": "192.0.2.7"}],
            "attachments": [{"filename": "invoice.pdf.exe"}, {"filename": "report.xlsm"}],
            "wording_signals": ["urgency", "credential_request"],
        }
    )

    result = scan_email(evidence)

    assert result.score == 100
    assert result.verdict == "malicious"
    assert sum(reason.points for reason in result.reasons) == result.score
