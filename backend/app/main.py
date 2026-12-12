from fastapi import FastAPI

from app.api import health

app = FastAPI(title="Email Malicious Scorer")
app.include_router(health.router)
