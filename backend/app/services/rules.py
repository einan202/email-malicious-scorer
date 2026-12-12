from collections.abc import Iterator
from ipaddress import ip_address
from pathlib import PurePosixPath

import tldextract

from app.schemas import Reason, ScanRequest

extract_host = tldextract.TLDExtract(
    suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True
)
BRANDS = {"apple", "google", "microsoft", "paypal"}
LOOKALIKE_DIGITS = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s"})
SHORTENERS = {"bit.ly", "is.gd", "ow.ly", "t.co", "tinyurl.com"}
EXECUTABLE_SUFFIXES = {".bat", ".cmd", ".com", ".exe", ".js", ".msi", ".ps1", ".scr", ".vbs"}
DOCUMENT_SUFFIXES = {".doc", ".docx", ".jpg", ".pdf", ".png", ".txt", ".xls", ".xlsx"}
MACRO_SUFFIXES = {".docm", ".xlsm", ".pptm"}
EXECUTABLE_TYPES = {"application/x-dosexec", "application/x-msdownload"}


def registered_domain(host: str) -> str:
    return extract_host(host).top_domain_under_public_suffix or host


def is_ip_literal(host: str) -> bool:
    try:
        ip_address(host)
    except ValueError:
        return False
    return True


def authentication_reasons(email: ScanRequest) -> Iterator[Reason]:
    checks = (
        (email.authentication.dmarc, "dmarc_failed", 30, "DMARC reported a failure."),
        (email.authentication.spf, "spf_failed", 15, "SPF reported a failure."),
        (email.authentication.dkim, "dkim_failed", 10, "DKIM reported a failure."),
    )
    for outcome, code, points, message in checks:
        if outcome == "fail":
            yield Reason(code=code, category="authentication", points=points, message=message)


def sender_reasons(email: ScanRequest) -> Iterator[Reason]:
    if email.reply_to_domain and registered_domain(email.sender_domain) != registered_domain(
        email.reply_to_domain
    ):
        yield Reason(
            code="reply_to_mismatch",
            category="sender",
            points=15,
            message="Replies go to a different domain from the sender.",
        )

    label = extract_host(email.sender_domain).domain
    lookalike = label.translate(LOOKALIKE_DIGITS)
    if lookalike != label and lookalike in BRANDS:
        yield Reason(
            code="sender_brand_lookalike",
            category="sender",
            points=25,
            message="The sender domain resembles a well-known brand.",
        )


def link_reasons(email: ScanRequest) -> Iterator[Reason]:
    if any(
        link.displayed_host
        and registered_domain(link.displayed_host) != registered_domain(link.target_host)
        for link in email.links
    ):
        yield Reason(
            code="link_destination_mismatch",
            category="links",
            points=30,
            message="A link shows a different domain from its destination.",
        )
    if any(is_ip_literal(link.target_host) for link in email.links):
        yield Reason(
            code="link_ip_literal",
            category="links",
            points=20,
            message="A link points directly to an IP address.",
        )
    if any(registered_domain(link.target_host) in SHORTENERS for link in email.links):
        yield Reason(
            code="link_shortener",
            category="links",
            points=5,
            message="A shortened link hides its final destination.",
        )


def attachment_reasons(email: ScanRequest) -> Iterator[Reason]:
    suffixes = [
        PurePosixPath(attachment.filename.lower().rstrip(" .")).suffixes
        for attachment in email.attachments
    ]
    if any(
        len(parts) >= 2 and parts[-2] in DOCUMENT_SUFFIXES and parts[-1] in EXECUTABLE_SUFFIXES
        for parts in suffixes
    ):
        yield Reason(
            code="attachment_disguised",
            category="attachments",
            points=35,
            message="An attachment has a document extension followed by an executable extension.",
        )
    elif any(parts and parts[-1] in EXECUTABLE_SUFFIXES for parts in suffixes) or any(
        attachment.media_type
        and attachment.media_type.split(";", 1)[0].strip().lower() in EXECUTABLE_TYPES
        for attachment in email.attachments
    ):
        yield Reason(
            code="attachment_executable",
            category="attachments",
            points=35,
            message="An attachment's extension or media type indicates an executable file.",
        )
    if any(parts and parts[-1] in MACRO_SUFFIXES for parts in suffixes):
        yield Reason(
            code="attachment_macro_enabled",
            category="attachments",
            points=20,
            message="An Office attachment format can contain macros.",
        )


def wording_reasons(email: ScanRequest) -> Iterator[Reason]:
    messages = {
        "urgency": "The message uses urgency or pressure wording.",
        "credential_request": "The wording suggests a request for credentials.",
    }
    for code in dict.fromkeys(email.wording_signals):
        yield Reason(code=code, category="content", points=5, message=messages[code])
