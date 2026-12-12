import logging
import sqlite3
from typing import Annotated

from fastapi import APIRouter, Depends, Request

from app.api.deps import require_api_key
from app.schemas import ScanRequest, ScanResponse
from app.services.banner import render_banner, render_home
from app.services.scoring import scan_email

router = APIRouter(prefix="/api/v1")
logger = logging.getLogger(__name__)
Profile = Annotated[str, Depends(require_api_key)]


@router.post("/scan")
def scan(evidence: ScanRequest, request: Request, profile: Profile) -> ScanResponse:
    store = request.app.state.store
    sender = evidence.sender
    blocked = bool(store.matching(profile, sender.email, sender.domain))
    result = scan_email(evidence, request.app.state.intel, blocked=blocked)
    try:
        messages = [reason.message for reason in result.reasons]
        store.record(profile, evidence.message_id, result.score, result.verdict, messages)
    except sqlite3.Error:
        # A verdict matters more than its history entry.
        logger.exception("could not save scan history")
    try:
        banner = render_banner(result.score, result.verdict, result.partial)
    except Exception:
        # The add-on can show the score as text; a picture must never cost the verdict.
        logger.exception("could not draw the score banner")
        return result
    return result.model_copy(update={"banner": banner})


@router.get("/status")
def status(request: Request, profile: Profile) -> dict[str, object]:
    """Lets the add-on confirm the address and key, and fills its home screen."""
    checks = request.app.state.intel.enabled
    recent = banner = None
    # The add-on reads an error here as "not connected", so extras must never cause one.
    try:
        recent = request.app.state.store.recent_counts(profile)
        banner = render_home(tuple(recent.values()), **checks)
    except sqlite3.Error:
        logger.exception("could not count recent scans")
    except Exception:
        logger.exception("could not draw the home banner")
    return {"status": "ok", "checks": checks, "recent": recent, "banner": banner}
