from app.schemas import Category, Reason, ScanRequest, ScanResponse, Verdict
from app.services import rules
from app.services.intel import Intel, IntelResult
from app.services.parsing import parse_link

CATEGORY_CAPS: dict[Category, int] = {
    "authentication": 40,
    "sender": 35,
    "links": 40,
    "attachments": 40,
    "content": 20,
    "reputation": 100,
    "blocklist": 100,
}


def verdict_for(score: int) -> Verdict:
    if score >= 70:
        return "malicious"
    if score >= 30:
        return "suspicious"
    return "low_risk"


def scan_email(
    email: ScanRequest, intel: Intel | None = None, *, blocked: bool = False
) -> ScanResponse:
    parsed = [parse_link(item.url, item.text) for item in email.urls]
    links = [link for link in parsed if link is not None]
    reputation = IntelResult()
    if intel:
        hashes = [item.sha256 for item in email.attachments if item.sha256]
        reputation = intel.check([item.url for item in email.urls], hashes)
    partial = email.partial or len(links) != len(parsed) or reputation.partial
    personal = [
        Reason(
            code="blocked_sender",
            category="blocklist",
            points=100,
            message="You blocked this sender.",
        )
    ]
    candidates = [
        *(personal if blocked else []),
        *reputation.reasons,
        *rules.authentication_reasons(email),
        *rules.sender_reasons(email),
        *rules.link_reasons(links),
        *rules.attachment_reasons(email),
        *rules.wording_reasons(email),
    ]
    remaining = CATEGORY_CAPS.copy()
    score = 0
    reasons: list[Reason] = []
    for candidate in sorted(candidates, key=lambda item: item.points, reverse=True):
        points = min(candidate.points, remaining[candidate.category], 100 - score)
        if points:
            remaining[candidate.category] -= points
            score += points
            reasons.append(candidate.model_copy(update={"points": points}))

    reasons.sort(key=lambda reason: reason.points, reverse=True)
    return ScanResponse(score=score, verdict=verdict_for(score), reasons=reasons, partial=partial)
