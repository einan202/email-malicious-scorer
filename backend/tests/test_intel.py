from collections.abc import Callable

import httpx2
import pytest
from fakes import BAD_HASH, BAD_URL, ODD_URL, fake_answer

from app.services.intel import Intel

Handler = Callable[[httpx2.Request], httpx2.Response]


def fake(request: httpx2.Request) -> httpx2.Response:
    status, body = fake_answer(request.method, request.url.path, request.content)
    return httpx2.Response(status, json=body)


def make_intel(
    handler: Handler = fake, sb_key: str = "sb-key", vt_key: str = "vt-key"
) -> tuple[Intel, list[httpx2.Request]]:
    seen: list[httpx2.Request] = []

    def record(request: httpx2.Request) -> httpx2.Response:
        seen.append(request)
        return handler(request)

    client = httpx2.Client(transport=httpx2.MockTransport(record))
    return Intel(client, safe_browsing_key=sb_key, virustotal_key=vt_key), seen


def codes(intel: Intel, urls: list[str], hashes: list[str] | None = None) -> list[str]:
    return [reason.code for reason in intel.check(urls, hashes or []).reasons]


def test_safe_browsing_match_is_reported() -> None:
    intel, _ = make_intel(vt_key="")

    assert codes(intel, [BAD_URL]) == ["safe_browsing_match"]


@pytest.mark.parametrize(
    ("urls", "hashes", "code", "points"),
    [
        ([], [BAD_HASH], "virustotal_malicious", 100),
        ([ODD_URL], [], "virustotal_flagged", 25),
    ],
)
def test_virustotal_engines_decide_the_points(
    urls: list[str], hashes: list[str], code: str, points: int
) -> None:
    intel, _ = make_intel(sb_key="")

    result = intel.check(urls, hashes)

    assert [(reason.code, reason.points) for reason in result.reasons] == [(code, points)]
    assert result.partial is False


def test_unknown_items_are_neutral() -> None:
    intel, _ = make_intel()

    result = intel.check(["https://example.org/"], ["b" * 64])

    assert (result.reasons, result.partial) == ([], False)


def _too_many(_: httpx2.Request) -> httpx2.Response:
    return httpx2.Response(429)


def _timeout(request: httpx2.Request) -> httpx2.Response:
    raise httpx2.ReadTimeout("slow", request=request)


def _garbage(_: httpx2.Request) -> httpx2.Response:
    return httpx2.Response(200, text="<html>")


def _wrong_shape(_: httpx2.Request) -> httpx2.Response:
    return httpx2.Response(200, json=[1, 2])


@pytest.mark.parametrize("handler", [_too_many, _timeout, _garbage, _wrong_shape])
def test_provider_failures_mark_the_scan_partial(handler: Handler) -> None:
    intel, _ = make_intel(handler)

    result = intel.check([BAD_URL], [BAD_HASH])

    assert (result.reasons, result.partial) == ([], True)


def test_nothing_is_sent_without_keys() -> None:
    intel, seen = make_intel(sb_key="", vt_key="")

    result = intel.check([BAD_URL], [BAD_HASH])

    assert (seen, result.partial) == ([], False)


def test_only_safe_data_leaves_the_backend() -> None:
    intel, seen = make_intel()

    intel.check(
        [
            "https://user:pw@example.org/path?token=secret#frag",
            "http://192.168.1.1/admin",
            "http://intranet/wiki",
            "javascript:alert(1)",
        ],
        [],
    )

    sent = " ".join(f"{request.url} {request.content.decode()}" for request in seen)
    assert "https://example.org/path" in sent
    for private in ("secret", "user:pw", "192.168", "intranet", "javascript", "sb-key", "vt-key"):
        assert private not in sent


def test_virustotal_lookups_are_limited_and_reported() -> None:
    intel, seen = make_intel(sb_key="")

    result = intel.check([f"https://example.org/{n}" for n in range(9)], [])

    assert len(seen) == 4
    assert result.partial is True


def test_answers_are_cached() -> None:
    intel, seen = make_intel()

    intel.check([BAD_URL], [BAD_HASH])
    first = len(seen)
    intel.check([BAD_URL], [BAD_HASH])

    assert len(seen) == first
