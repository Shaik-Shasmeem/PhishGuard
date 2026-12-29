"""PhishGuard API.  Run:  python -m uvicorn app.main:app --reload"""
from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from . import advice_i18n, db, pipeline
from .schemas import AnalysisResult


@asynccontextmanager
async def lifespan(_: FastAPI):
    db.init_db()
    yield


app = FastAPI(title="PhishGuard", version="0.1.0", lifespan=lifespan)


class AnalyzeRequest(BaseModel):
    input: str = Field(max_length=50_000, description="A URL, a raw email (with headers) or an SMS text")
    input_type: Literal["auto", "url", "email", "sms"] = "auto"

    @field_validator("input")
    @classmethod
    def not_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("input must not be blank")
        return v


@app.get("/")
def root():
    return {"app": "PhishGuard", "docs": "/docs", "dashboard": "/dashboard/", "endpoints": ["POST /analyze", "GET /history", "GET /stats"]}


@app.post("/analyze", response_model=AnalysisResult)
def analyze(req: AnalyzeRequest):
    result = pipeline.analyze(req.input, req.input_type)
    result.history_id = db.save(result, req.input)
    return result


@app.get("/advice/i18n")
def get_advice_i18n():
    """All advice tips, verdict sentences and labels in English / Telugu / Hindi, keyed by stable id."""
    return advice_i18n.table()


@app.get("/history")
def get_history(limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0), verdict: Literal["safe", "suspicious", "malicious"] | None = None):
    return db.history(limit, offset, verdict)


@app.delete("/history")
def clear_history(confirm: str | None = None):
    if confirm != "CLEAR":
        raise HTTPException(400, "Refusing to delete history: pass ?confirm=CLEAR to confirm")
    return {"deleted": db.clear_history()}


@app.get("/history/{entry_id}")
def get_history_entry(entry_id: int):
    entry = db.get_entry(entry_id)
    if not entry:
        raise HTTPException(404, "No such history entry")
    return entry


@app.get("/stats")
def get_stats():
    return db.stats()


# Static dashboard (no build step, no CDNs). Mounted last so API routes take precedence.
app.mount("/dashboard", StaticFiles(directory=Path(__file__).resolve().parent.parent / "dashboard", html=True), name="dashboard")
