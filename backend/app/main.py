"""Slopsquatting Guard — HTTP service.

Endpoints
---------
GET  /healthz              liveness
POST /api/check            score one package
POST /api/scan             score every dependency in a pasted manifest
GET  /api/corpus           reference corpus size, for the methodology panel
"""

from __future__ import annotations

import asyncio
import os
from contextlib import asynccontextmanager
from dataclasses import asdict
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import manifest, registries, scoring
from .corpus import NPM_POPULAR, PYPI_POPULAR

FRONTEND_DIR = Path(__file__).resolve().parents[2] / "frontend"
MAX_PACKAGES_PER_SCAN = int(os.getenv("MAX_PACKAGES_PER_SCAN", "40"))
CONCURRENCY = int(os.getenv("SCAN_CONCURRENCY", "8"))


@asynccontextmanager
async def lifespan(_: FastAPI):
    yield
    await registries.close_client()


app = FastAPI(
    title="Slopsquatting Guard",
    version="1.0.0",
    description="Blocks hallucinated and typosquatted packages before they resolve.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


class CheckRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=214)
    ecosystem: str = Field("npm", pattern="^(npm|pypi)$")


class ScanRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=200_000)
    format: str | None = Field(
        None, pattern="^(package.json|requirements.txt|python-source|js-source)$"
    )


def _serialise(assessment: scoring.Assessment) -> dict:
    payload = asdict(assessment)
    payload["score_percent"] = round(assessment.score * 100, 1)
    return payload


async def _assess_one(ecosystem: str, name: str) -> scoring.Assessment:
    record = await registries.fetch(ecosystem, name)
    return scoring.assess(record)


@app.get("/healthz")
async def healthz() -> dict:
    return {"status": "ok", "service": "slopsquatting-guard", "version": "1.0.0"}


@app.get("/api/corpus")
async def corpus_info() -> dict:
    return {
        "npm_reference_names": len(NPM_POPULAR),
        "pypi_reference_names": len(PYPI_POPULAR),
        "block_threshold": scoring.BLOCK_THRESHOLD,
        "review_threshold": scoring.REVIEW_THRESHOLD,
        "weights": scoring.WEIGHTS,
    }


@app.get("/api/feed")
async def feed(limit: int = 8) -> JSONResponse:
    """Score packages published to PyPI in the last few minutes."""
    limit = max(1, min(limit, 15))
    names = await registries.fetch_pypi_newest(limit)
    if not names:
        return JSONResponse({"ecosystem": "pypi", "results": [], "note": "feed unavailable"})

    semaphore = asyncio.Semaphore(CONCURRENCY)

    async def bounded(name: str) -> scoring.Assessment:
        async with semaphore:
            return await _assess_one("pypi", name)

    assessments = await asyncio.gather(*(bounded(n) for n in names))
    return JSONResponse(
        {"ecosystem": "pypi", "results": [_serialise(a) for a in assessments]}
    )


@app.post("/api/check")
async def check(request: CheckRequest) -> JSONResponse:
    name = request.name.strip()
    if not name:
        raise HTTPException(status_code=422, detail="Package name is required.")
    try:
        assessment = await _assess_one(request.ecosystem, name)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return JSONResponse(_serialise(assessment))


@app.post("/api/scan")
async def scan(request: ScanRequest) -> JSONResponse:
    ecosystem, names = manifest.parse(request.content, request.format)
    if not names:
        raise HTTPException(
            status_code=422,
            detail="No dependencies found. Paste a package.json, a requirements.txt, or source with imports.",
        )

    truncated = len(names) > MAX_PACKAGES_PER_SCAN
    names = names[:MAX_PACKAGES_PER_SCAN]

    semaphore = asyncio.Semaphore(CONCURRENCY)

    async def bounded(name: str) -> scoring.Assessment:
        async with semaphore:
            return await _assess_one(ecosystem, name)

    assessments = await asyncio.gather(*(bounded(n) for n in names))

    order = {"BLOCK": 0, "PHANTOM": 1, "REVIEW": 2, "UNKNOWN": 3, "CLEAR": 4}
    assessments.sort(key=lambda a: (order.get(a.verdict, 5), -a.score))

    summary = {
        "total": len(assessments),
        "blocked": sum(1 for a in assessments if a.verdict == "BLOCK"),
        "phantom": sum(1 for a in assessments if a.verdict == "PHANTOM"),
        "review": sum(1 for a in assessments if a.verdict == "REVIEW"),
        "clear": sum(1 for a in assessments if a.verdict == "CLEAR"),
        "unknown": sum(1 for a in assessments if a.verdict == "UNKNOWN"),
    }

    return JSONResponse(
        {
            "ecosystem": ecosystem,
            "truncated": truncated,
            "limit": MAX_PACKAGES_PER_SCAN,
            "summary": summary,
            "results": [_serialise(a) for a in assessments],
        }
    )


if FRONTEND_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")

    @app.get("/")
    async def index() -> FileResponse:
        return FileResponse(str(FRONTEND_DIR / "index.html"))
