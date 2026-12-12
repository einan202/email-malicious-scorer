"""Reputation lookups: Google Safe Browsing for links, VirusTotal for links and file hashes."""

import base64
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from ipaddress import ip_address
from urllib.parse import urlsplit, urlunsplit

import httpx2

from app.core.config import ProviderSettings
from app.schemas import Reason
from app.services.parsing import as_browser_reads, is_ip_literal, normalize_host

MAX_VIRUSTOTAL_LOOKUPS = 4  # the free tier allows 4 requests per minute
REQUEST_TIMEOUT = 3.0
TOTAL_BUDGET = 10.0  # the Gmail add-on must answer within 30 seconds
CACHE_SECONDS = 3600
CACHE_SIZE = 1000


class ProviderError(Exception):
    """A lookup did not give a usable answer, so the scan is partial."""


@dataclass
class IntelResult:
    reasons: list[Reason] = field(default_factory=list)
    partial: bool = False


def public_url(url: str) -> str | None:
    """The part of a link that is safe to share, or None for private and non-web links."""
    try:
        parts = urlsplit(as_browser_reads(url))
        host = normalize_host(parts.hostname or "")
        port = f":{parts.port}" if parts.port else ""
    except ValueError:
        return None
    if parts.scheme.lower() not in {"http", "https"} or "." not in host:
        return None
    if is_ip_literal(host) and not _is_global(host):
        return None
    if host.endswith((".local", ".internal", ".localhost")):
        return None
    return urlunsplit((parts.scheme.lower(), host + port, parts.path or "/", "", ""))


def _is_global(host: str) -> bool:
    return ip_address(host.strip("[]")).is_global


def _reputation(code: str, points: int, message: str) -> Reason:
    return Reason(code=code, category="reputation", points=points, message=message)


class Intel:
    def __init__(
        self,
        client: httpx2.Client,
        *,
        safe_browsing_key: str = "",
        virustotal_key: str = "",
        safe_browsing_url: str = ProviderSettings.safe_browsing_url,
        virustotal_url: str = ProviderSettings.virustotal_url,
    ) -> None:
        self._client = client
        self._safe_browsing_key = safe_browsing_key
        self._virustotal_key = virustotal_key
        self._safe_browsing_url = safe_browsing_url.rstrip("/")
        self._virustotal_url = virustotal_url.rstrip("/")
        self._cache: dict[str, tuple[float, int]] = {}

    @property
    def enabled(self) -> dict[str, bool]:
        return {
            "safe_browsing": bool(self._safe_browsing_key),
            "virustotal": bool(self._virustotal_key),
        }

    def check(self, urls: Sequence[str], hashes: Sequence[str]) -> IntelResult:
        result = IntelResult()
        deadline = time.monotonic() + TOTAL_BUDGET
        shared = list(dict.fromkeys(clean for url in urls if (clean := public_url(url))))
        if self._safe_browsing_key and shared:
            self._check_safe_browsing(shared, result)
        if self._virustotal_key:
            self._check_virustotal(shared, hashes, deadline, result)
        return result

    def _check_safe_browsing(self, urls: list[str], result: IntelResult) -> None:
        # Hits are kept here: the cache may be cleared before the answer is built.
        hits = {url for url in urls if self._cached(f"sb:{url}")}
        unknown = [url for url in urls if self._cached(f"sb:{url}") is None]
        try:
            if unknown:
                matched = self._ask_safe_browsing(unknown)
                hits.update(url for url in unknown if url in matched)
                for url in unknown:
                    self._remember(f"sb:{url}", int(url in matched))
        except ProviderError:
            result.partial = True
        hosts = sorted({urlsplit(url).hostname or "" for url in hits})
        if hosts:
            result.reasons.append(
                _reputation(
                    "safe_browsing_match",
                    100,
                    f"Google Safe Browsing lists a link to {hosts[0]} as dangerous.",
                )
            )

    def _ask_safe_browsing(self, urls: list[str]) -> set[str]:
        body = {
            "client": {"clientId": "email-malicious-scorer", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url} for url in urls],
            },
        }
        answer = self._request(
            "POST",
            f"{self._safe_browsing_url}/v4/threatMatches:find",
            headers={"x-goog-api-key": self._safe_browsing_key},
            json=body,
        )
        try:
            return {match["threat"]["url"] for match in answer.get("matches", [])}
        except (AttributeError, KeyError, TypeError) as error:
            raise ProviderError from error

    def _check_virustotal(
        self, urls: list[str], hashes: Sequence[str], deadline: float, result: IntelResult
    ) -> None:
        items = [(f"files/{digest}", "an attachment") for digest in dict.fromkeys(hashes)]
        items += [
            (
                f"urls/{base64.urlsafe_b64encode(url.encode()).decode().rstrip('=')}",
                f"a link to {urlsplit(url).hostname}",
            )
            for url in urls
        ]
        lookups = 0
        worst: tuple[int, str] = (0, "")
        for path, what in items:
            engines = self._cached(f"vt:{path}")
            if engines is None:
                if lookups >= MAX_VIRUSTOTAL_LOOKUPS or time.monotonic() > deadline:
                    result.partial = True
                    continue
                lookups += 1
                try:
                    engines = self._ask_virustotal(path)
                except ProviderError:
                    result.partial = True
                    continue
                self._remember(f"vt:{path}", engines)
            worst = max(worst, (engines, what))
        engines, what = worst
        if engines >= 3:
            message = f"VirusTotal: {engines} engines call {what} malicious."
            result.reasons.append(_reputation("virustotal_malicious", 100, message))
        elif engines:
            message = f"VirusTotal: {engines} engine(s) flag {what}."
            result.reasons.append(_reputation("virustotal_flagged", 25, message))

    def _ask_virustotal(self, path: str) -> int:
        answer = self._request(
            "GET",
            f"{self._virustotal_url}/api/v3/{path}",
            headers={"x-apikey": self._virustotal_key},
            unknown_is_empty=True,
        )
        if not answer:
            return 0
        try:
            return int(answer["data"]["attributes"]["last_analysis_stats"]["malicious"])
        except (KeyError, TypeError, ValueError) as error:
            raise ProviderError from error

    def _request(
        self, method: str, url: str, *, unknown_is_empty: bool = False, **kwargs: object
    ) -> dict:
        try:
            response = self._client.request(method, url, timeout=REQUEST_TIMEOUT, **kwargs)
            if unknown_is_empty and response.status_code == 404:
                return {}
            response.raise_for_status()
            answer = response.json()
        except (httpx2.HTTPError, ValueError) as error:
            raise ProviderError from error
        if not isinstance(answer, dict):
            raise ProviderError
        return answer

    def _cached(self, key: str) -> int | None:
        entry = self._cache.get(key)
        if entry and entry[0] > time.monotonic():
            return entry[1]
        return None

    def _remember(self, key: str, value: int) -> None:
        if len(self._cache) >= CACHE_SIZE:
            self._cache.clear()
        self._cache[key] = (time.monotonic() + CACHE_SECONDS, value)
