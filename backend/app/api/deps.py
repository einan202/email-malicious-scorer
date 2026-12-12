from hashlib import sha256
from secrets import compare_digest
from typing import Annotated

from fastapi import HTTPException, Request, Security
from fastapi.security import APIKeyHeader

api_key_header = APIKeyHeader(name="x-api-key", auto_error=False)


def require_api_key(
    request: Request, api_key: Annotated[str | None, Security(api_key_header)]
) -> str:
    """Check the key and return the profile whose data this request may use."""
    if not api_key or not compare_digest(api_key.encode(), request.app.state.api_key):
        raise HTTPException(status_code=401, detail="Invalid or missing API key")
    return sha256(api_key.encode()).hexdigest()[:16]
