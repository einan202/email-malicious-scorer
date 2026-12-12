from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from app.api.deps import require_api_key
from app.services.store import HISTORY_LIMIT, normalize_entry

router = APIRouter(prefix="/api/v1")
Profile = Annotated[str, Depends(require_api_key)]


class BlocklistEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    value: Annotated[str, Field(min_length=3, max_length=320)]


@router.get("/blocklist")
def list_blocked(request: Request, profile: Profile) -> list[str]:
    return request.app.state.store.blocklist(profile)


@router.post("/blocklist", status_code=201)
def block(entry: BlocklistEntry, request: Request, profile: Profile) -> BlocklistEntry:
    try:
        value = normalize_entry(entry.value)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    request.app.state.store.block(profile, value)
    return BlocklistEntry(value=value)


@router.delete("/blocklist/{value:path}")
def unblock(value: str, request: Request, profile: Profile) -> dict[str, list[str]]:
    store = request.app.state.store
    store.unblock(profile, value)
    return {"still_blocked_by": store.matching(profile, value, value.rpartition("@")[2])}


@router.get("/history")
def history(
    request: Request,
    profile: Profile,
    limit: Annotated[int, Query(ge=1, le=HISTORY_LIMIT)] = 20,
) -> list[dict[str, object]]:
    return request.app.state.store.history(profile, limit)
