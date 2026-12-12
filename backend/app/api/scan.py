from fastapi import APIRouter, Depends, Request

from app.api.deps import require_api_key
from app.schemas import ScanRequest, ScanResponse
from app.services.scoring import scan_email

router = APIRouter(prefix="/api/v1", dependencies=[Depends(require_api_key)])


@router.post("/scan")
def scan(evidence: ScanRequest, request: Request) -> ScanResponse:
    return scan_email(evidence, request.app.state.intel)


@router.get("/status")
def status(request: Request) -> dict[str, object]:
    """Lets the add-on confirm both the address and the key."""
    return {"status": "ok", "checks": request.app.state.intel.enabled}
