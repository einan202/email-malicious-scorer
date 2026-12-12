from fastapi import APIRouter, Depends

from app.api.deps import require_api_key
from app.schemas import ScanRequest, ScanResponse
from app.services.scoring import scan_email

router = APIRouter(prefix="/api/v1", dependencies=[Depends(require_api_key)])


@router.post("/scan")
def scan(evidence: ScanRequest) -> ScanResponse:
    return scan_email(evidence)


@router.get("/status")
def status() -> dict[str, str]:
    """Lets the add-on confirm both the address and the key."""
    return {"status": "ok"}
