from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.api import health, scan
from app.core.config import load_api_key


@asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncIterator[None]:
    application.state.api_key = load_api_key()
    yield


app = FastAPI(title="Email Malicious Scorer", lifespan=lifespan, max_body_size=256 * 1024)
app.include_router(health.router)
app.include_router(scan.router)


@app.exception_handler(RequestValidationError)
async def invalid_request(_: Request, __: RequestValidationError) -> JSONResponse:
    return JSONResponse(status_code=422, content={"detail": "Invalid request data"})
