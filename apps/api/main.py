from __future__ import annotations

import os

from fastapi import FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from routes import lessons, projects, remediations, repo_sources, scans

from db import get_conn

app = FastAPI(title="IronGuard Ai API", version="2.0.0")

raw_origins = os.getenv("CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000")
allow_origins = [o.strip() for o in raw_origins.split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allow_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


@app.get("/health")
def health() -> dict:
    try:
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1 AS ok")
                cur.fetchone()
        return {"status": "ok", "database": "connected"}
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Database unavailable: {exc}",
        ) from exc


app.include_router(repo_sources.router, prefix="/api/projects", tags=["projects"])
app.include_router(projects.router, prefix="/api/projects", tags=["projects"])
app.include_router(scans.router, prefix="/api/scans", tags=["scans"])
app.include_router(scans.internal_router, prefix="/api/internal", tags=["internal"])
app.include_router(lessons.router, prefix="/api/lessons", tags=["lessons"])
app.include_router(remediations.scans_router, prefix="/api/scans", tags=["remediations"])
app.include_router(remediations.router, prefix="/api/remediations", tags=["remediations"])