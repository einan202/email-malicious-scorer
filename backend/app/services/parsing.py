"""Turn raw strings from an email into hosts the rules can compare."""

import re
from dataclasses import dataclass
from ipaddress import ip_address
from urllib.parse import urlsplit

import tldextract

extract_host = tldextract.TLDExtract(
    suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True
)

# Endings that look like domain endings but usually mean a file name in link text.
FILE_ENDINGS = frozenset(
    [
        "csv",
        "doc",
        "docm",
        "docx",
        "gif",
        "htm",
        "html",
        "jpeg",
        "jpg",
        "json",
        "md",
        "pdf",
        "png",
        "ppt",
        "pptx",
        "txt",
        "xls",
        "xlsm",
        "xlsx",
        "xml",
        "zip",
    ]
)
SCRIPT_SCHEMES = frozenset({"data", "javascript", "vbscript"})
TEXT_DOMAIN = re.compile(r"(https?://|www\.)?((?:[\w-]+\.)+([a-z]{2,}))", re.IGNORECASE)


@dataclass(frozen=True)
class ParsedLink:
    scheme: str
    host: str
    has_userinfo: bool
    displayed_host: str


def normalize_host(value: str) -> str:
    host = value.strip().rstrip(".").lower()
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def registered_domain(host: str) -> str:
    return extract_host(host).top_domain_under_public_suffix or host


def is_ip_literal(host: str) -> bool:
    try:
        ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def domain_in_text(text: str) -> str:
    """The domain a link's visible text claims to open, or "" if it names none."""
    for match in TEXT_DOMAIN.finditer(text):
        prefix, domain, ending = match.groups()
        if prefix or ending.lower() not in FILE_ENDINGS:
            return normalize_host(domain)
    return ""


def parse_link(url: str, text: str) -> ParsedLink | None:
    """Return None when the URL cannot be read, so the caller can report a partial scan."""
    try:
        parts = urlsplit(url.strip())
        host = parts.hostname or ""
        has_userinfo = parts.username is not None
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme in {"http", "https"} and not host:
        return None
    return ParsedLink(scheme, normalize_host(host), has_userinfo, domain_in_text(text))
