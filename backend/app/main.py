from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx2
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.api import health, scan, user
from app.core.config import load_api_key, load_database_path, load_providers
from app.services.intel import Intel
from app.services.store import Store


@asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncIterator[None]:
    application.state.api_key = load_api_key()
    application.state.store = Store(load_database_path())
    providers = load_providers()
    with httpx2.Client() as client:
        application.state.intel = Intel(
            client,
            safe_browsing_key=providers.safe_browsing_key,
            virustotal_key=providers.virustotal_key,
            safe_browsing_url=providers.safe_browsing_url,
            virustotal_url=providers.virustotal_url,
        )
        yield


app = FastAPI(title="Email Malicious Scorer", lifespan=lifespan, max_body_size=256 * 1024)
app.include_router(health.router)
app.include_router(scan.router)
app.include_router(user.router)


@app.exception_handler(RequestValidationError)
async def invalid_request(_: Request, __: RequestValidationError) -> JSONResponse:
    return JSONResponse(status_code=422, content={"detail": "Invalid request data"})
