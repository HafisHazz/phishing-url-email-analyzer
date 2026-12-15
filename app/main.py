"""FastAPI AI/Heuristic Phishing URL & Email Spoofing Analyzer."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from app.email_analyzer import analyze_email
from app.url_analyzer import analyze_url

BASE_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = BASE_DIR / "frontend"


class UrlRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=2000)


class EmailRequest(BaseModel):
    raw_email: str = Field(..., min_length=10, max_length=20000)


def create_app() -> FastAPI:
    app = FastAPI(title="Phishing URL & Email Threat Analyzer", version="1.0.0")

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/api/analyze-url")
    def scan_url(req: UrlRequest) -> dict[str, object]:
        return analyze_url(req.url)

    @app.post("/api/analyze-email")
    def scan_email(req: EmailRequest) -> dict[str, object]:
        return analyze_email(req.raw_email)

    if FRONTEND_DIR.exists():
        @app.get("/")
        def index() -> FileResponse:
            return FileResponse(FRONTEND_DIR / "index.html")

    return app


app = create_app()
