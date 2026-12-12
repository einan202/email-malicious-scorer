"""Local signals. Each function yields the reasons it found; scoring applies the caps."""

import re
from collections.abc import Iterator, Sequence
from pathlib import PurePosixPath

from app.schemas import Category, Reason, ScanRequest
from app.services.parsing import (
    SCRIPT_SCHEMES,
    ParsedLink,
    extract_host,
    is_ip_literal,
    normalize_host,
    registered_domain,
)

BRANDS: dict[str, frozenset[str]] = {
    "amazon": frozenset({"amazon.com", "amazon.co.uk", "amazon.de", "amazonses.com"}),
    "apple": frozenset({"apple.com", "icloud.com"}),
    "binance": frozenset({"binance.com"}),
    "coinbase": frozenset({"coinbase.com"}),
    "dhl": frozenset({"dhl.com"}),
    "docusign": frozenset({"docusign.com", "docusign.net"}),
    "dropbox": frozenset({"dropbox.com", "dropboxmail.com"}),
    "facebook": frozenset({"facebook.com", "facebookmail.com", "meta.com"}),
    "fedex": frozenset({"fedex.com"}),
    "google": frozenset({"google.com"}),
    "instagram": frozenset({"instagram.com"}),
    "linkedin": frozenset({"linkedin.com"}),
    "microsoft": frozenset(
        {"microsoft.com", "office.com", "outlook.com", "live.com", "office365.com"}
    ),
    "netflix": frozenset({"netflix.com"}),
    "paypal": frozenset({"paypal.com"}),
}
# A brand name plus one of these reads as an organisation, not as a person's name.
ORGANISATION_WORDS = frozenset(
    [
        "account",
        "accounts",
        "admin",
        "alert",
        "alerts",
        "billing",
        "care",
        "customer",
        "delivery",
        "help",
        "helpdesk",
        "noreply",
        "notification",
        "notifications",
        "official",
        "payments",
        "security",
        "service",
        "services",
        "shipping",
        "support",
        "team",
        "verification",
    ]
)
SHORTENERS = frozenset(
    [
        "bit.ly",
        "buff.ly",
        "cutt.ly",
        "goo.gl",
        "is.gd",
        "ow.ly",
        "rb.gy",
        "rebrand.ly",
        "t.co",
        "tiny.cc",
        "tinyurl.com",
    ]
)
RISKY_TLDS = frozenset(
    [
        "buzz",
        "cam",
        "click",
        "cf",
        "ga",
        "gq",
        "icu",
        "ml",
        "monster",
        "rest",
        "tk",
        "top",
        "work",
        "xyz",
        "zip",
    ]
)
EXECUTABLE_SUFFIXES = frozenset(
    f".{ending}"
    for ending in [
        "apk",
        "bat",
        "cmd",
        "com",
        "dll",
        "exe",
        "hta",
        "htm",
        "html",
        "img",
        "iso",
        "jar",
        "js",
        "jse",
        "lnk",
        "msi",
        "pif",
        "ps1",
        "scr",
        "svg",
        "vbe",
        "vbs",
        "vhd",
        "wsf",
    ]
)
DOCUMENT_SUFFIXES = frozenset(
    {".csv", ".doc", ".docx", ".jpg", ".pdf", ".png", ".txt", ".xls", ".xlsx"}
)
MACRO_SUFFIXES = frozenset({".docm", ".dotm", ".pptm", ".xlam", ".xlsm"})
ARCHIVE_SUFFIXES = frozenset({".7z", ".cab", ".gz", ".rar", ".tar", ".zip"})
EXECUTABLE_TYPES = frozenset({"application/x-dosexec", "application/x-msdownload"})

WORDING: dict[str, tuple[str, re.Pattern[str]]] = {
    "urgency": (
        "The message uses urgency or pressure wording.",
        re.compile(
            r"\burgent(ly)?\b|\bimmediate(ly)? action\b|\bwithin 24 hours\b|\baction required\b"
            r"|\baccount (has been |will be )?(suspended|locked|disabled|closed)\b",
            re.IGNORECASE,
        ),
    ),
    "credential_request": (
        "The wording suggests a request for credentials.",
        re.compile(
            r"\b(verify|confirm) your (account|identity|email|password)\b"
            r"|\bpassword (will )?expire|\bunusual (sign-?in|login) activity\b",
            re.IGNORECASE,
        ),
    ),
    "payment_request": (
        "The message asks for a payment or gift cards.",
        re.compile(
            r"\bwire transfer\b|\bgift cards?\b|\bupdate your (payment|billing|bank)\b",
            re.IGNORECASE,
        ),
    ),
}


def reason(code: str, category: Category, points: int, message: str) -> Reason:
    return Reason(code=code, category=category, points=points, message=message)


def authentication_reasons(email: ScanRequest) -> Iterator[Reason]:
    auth = email.authentication
    if auth.dmarc == "fail":
        yield reason("dmarc_failed", "authentication", 30, "DMARC reported a failure.")
    if auth.spf == "fail":
        yield reason("spf_failed", "authentication", 15, "SPF reported a failure.")
    if auth.spf == "softfail":
        yield reason("spf_softfail", "authentication", 8, "SPF reported a soft failure.")
    if auth.dkim == "fail":
        yield reason("dkim_failed", "authentication", 10, "DKIM reported a failure.")


def looks_like(label: str) -> str:
    """Undo common character swaps: paypa1 -> paypal, rn -> m."""
    return label.translate(str.maketrans("0135", "oles")).replace("rn", "m").replace("vv", "w")


def claims_brand(name: str, brand: str) -> bool:
    words = re.findall(r"[a-z0-9-]+", name)
    if brand not in words:
        return False
    return name in {brand, f"{brand}.com"} or any(word in ORGANISATION_WORDS for word in words)


def sender_reasons(email: ScanRequest) -> Iterator[Reason]:
    host = normalize_host(email.sender.domain)
    domain = registered_domain(host)
    label = extract_host(host).domain
    name = email.sender.name.strip().lower()

    if email.reply_to_domain and domain != registered_domain(normalize_host(email.reply_to_domain)):
        yield reason(
            "reply_to_mismatch", "sender", 15, "Replies go to a different domain from the sender."
        )

    shown = re.search(r"[\w.+-]+@([\w-]+(\.[\w-]+)+)", name)
    if shown and registered_domain(shown.group(1)) != domain:
        yield reason(
            "sender_name_address_mismatch",
            "sender",
            25,
            "The sender name shows an address from another domain.",
        )

    for brand, official in BRANDS.items():
        if domain in official:
            continue
        if claims_brand(name, brand):
            yield reason(
                "sender_name_impersonation",
                "sender",
                20,
                f"The sender name claims to be {brand}, but the address is not theirs.",
            )
        if label != brand and looks_like(label) == brand:
            yield reason(
                "sender_brand_lookalike",
                "sender",
                25,
                "The sender domain resembles a well-known brand.",
            )
        elif label != brand and re.search(rf"(^|[-_]){brand}([-_0-9]|$)", label):
            yield reason(
                "sender_brand_in_domain",
                "sender",
                15,
                f"The sender domain contains {brand} but does not belong to it.",
            )

    if "xn--" in host:
        yield reason(
            "sender_punycode", "sender", 20, "The sender domain may use lookalike characters."
        )


def link_reasons(links: Sequence[ParsedLink]) -> Iterator[Reason]:
    web = [link for link in links if link.host]
    checks = (
        (
            any(
                link.displayed_host
                and registered_domain(link.displayed_host) != registered_domain(link.host)
                for link in web
            ),
            "link_destination_mismatch",
            30,
            "A link shows a different domain from its destination.",
        ),
        (
            any(link.scheme in SCRIPT_SCHEMES for link in links),
            "link_script",
            25,
            "A link runs code instead of opening a page.",
        ),
        (
            any(link.has_userinfo for link in web),
            "link_userinfo",
            20,
            "A link hides its real destination before an @ sign.",
        ),
        (
            any(is_ip_literal(link.host) for link in web),
            "link_ip_literal",
            20,
            "A link points directly to an IP address.",
        ),
        (
            any("xn--" in link.host for link in web),
            "link_punycode",
            15,
            "A link domain may use lookalike characters.",
        ),
        (
            any(registered_domain(link.host) in SHORTENERS for link in web),
            "link_shortener",
            5,
            "A shortened link hides its final destination.",
        ),
        (
            any(link.host.rsplit(".", 1)[-1] in RISKY_TLDS for link in web),
            "link_risky_tld",
            5,
            "A link uses a domain ending that is often abused.",
        ),
    )
    for found, code, points, message in checks:
        if found:
            yield reason(code, "links", points, message)


def attachment_reasons(email: ScanRequest) -> Iterator[Reason]:
    suffixes = [
        PurePosixPath(item.filename.lower().rstrip(" .")).suffixes for item in email.attachments
    ]
    last = {parts[-1] for parts in suffixes if parts}
    disguised = any(
        len(parts) >= 2
        and parts[-2] in DOCUMENT_SUFFIXES
        and parts[-1] in EXECUTABLE_SUFFIXES | MACRO_SUFFIXES
        for parts in suffixes
    )
    executable_type = any(
        (item.media_type or "").split(";", 1)[0].strip().lower() in EXECUTABLE_TYPES
        for item in email.attachments
    )
    if disguised:
        yield reason(
            "attachment_disguised",
            "attachments",
            35,
            "An attachment pretends to be a document but has a risky extension.",
        )
    elif last & EXECUTABLE_SUFFIXES or executable_type:
        yield reason(
            "attachment_executable",
            "attachments",
            35,
            "An attachment can run code or open a fake page.",
        )
    if last & MACRO_SUFFIXES:
        yield reason(
            "attachment_macro_enabled",
            "attachments",
            20,
            "An Office attachment format can contain macros.",
        )
    if last & ARCHIVE_SUFFIXES:
        yield reason(
            "attachment_archive",
            "attachments",
            5,
            "A compressed attachment hides its contents.",
        )


def wording_reasons(email: ScanRequest) -> Iterator[Reason]:
    text = f"{email.subject}\n{email.body_text}"
    for code, (message, pattern) in WORDING.items():
        if pattern.search(text):
            yield reason(code, "content", 5, message)
