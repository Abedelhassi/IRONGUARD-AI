from __future__ import annotations

import json
import os
import re
import threading
from pathlib import Path
from typing import Any, Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Response, status
from pydantic import BaseModel, Field
from schemas import RemediationCreate, RemediationCreatedResponse

from db import get_conn

router = APIRouter()
scans_router = APIRouter()

_ALLOWED_PROVIDERS = {"openrouter", "gemini", "ollama", "dry-run"}
_SCHEMA_LOCK = threading.Lock()
_SCHEMA_READY = False

REMEDIATIONS_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS remediations (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id              UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    project_id           UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    status               TEXT NOT NULL DEFAULT 'queued'
                         CHECK (status IN ('queued', 'running', 'completed', 'partial', 'failed')),
    provider             TEXT NOT NULL DEFAULT 'openrouter'
                         CHECK (provider IN ('openrouter', 'gemini', 'ollama', 'dry-run')),
    only_files           TEXT[] NOT NULL DEFAULT '{}',
    max_retries          INT NOT NULL DEFAULT 2 CHECK (max_retries BETWEEN 0 AND 5),
    max_batches          INT CHECK (max_batches IS NULL OR max_batches BETWEEN 1 AND 50),
    include_dependencies BOOLEAN NOT NULL DEFAULT TRUE,
    attempts             INT NOT NULL DEFAULT 0,
    worker_id            TEXT,
    heartbeat_at         TIMESTAMPTZ,
    patch_available      BOOLEAN NOT NULL DEFAULT FALSE,
    patch_path           TEXT,
    report_path          TEXT,
    counts_json          JSONB NOT NULL DEFAULT '{}'::jsonb,
    report_json          JSONB,
    error_message        TEXT,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at           TIMESTAMPTZ,
    finished_at          TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_remediations_queue
    ON remediations (status, created_at) WHERE status = 'queued';
CREATE INDEX IF NOT EXISTS idx_remediations_scan
    ON remediations (scan_id, created_at DESC);
"""


FEEDBACK_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS remediation_feedback (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    record_key        TEXT NOT NULL UNIQUE,
    remediation_id    UUID REFERENCES remediations(id) ON DELETE SET NULL,
    scan_id           UUID REFERENCES scans(id) ON DELETE SET NULL,
    project_id        UUID REFERENCES projects(id) ON DELETE SET NULL,
    file_path         TEXT NOT NULL,
    language          TEXT,
    route             TEXT,
    provider          TEXT,
    status            TEXT NOT NULL,
    deterministic     BOOLEAN NOT NULL DEFAULT FALSE,
    rule_ids          TEXT[] NOT NULL DEFAULT '{}',
    project_map_json  JSONB,
    diff_text         TEXT,
    diff_truncated    BOOLEAN NOT NULL DEFAULT FALSE,
    diff_sha256       TEXT,
    verification_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    critique_json     JSONB,
    findings_json     JSONB NOT NULL DEFAULT '[]'::jsonb,
    user_decision     TEXT CHECK (user_decision IS NULL OR user_decision IN ('accepted', 'rejected')),
    decision_reason   TEXT,
    decided_at        TIMESTAMPTZ,
    record_json       JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_rem_feedback_remediation
    ON remediation_feedback (remediation_id);
CREATE INDEX IF NOT EXISTS idx_rem_feedback_rule_ids
    ON remediation_feedback USING GIN (rule_ids);
CREATE INDEX IF NOT EXISTS idx_rem_feedback_decision
    ON remediation_feedback (user_decision) WHERE user_decision IS NOT NULL;
"""


def _ensure_schema(conn: Any) -> None:
    global _SCHEMA_READY
    if _SCHEMA_READY:
        return
    with _SCHEMA_LOCK:
        if _SCHEMA_READY:
            return
        with conn.cursor() as cur:
            cur.execute(REMEDIATIONS_SCHEMA_SQL)
            cur.execute(FEEDBACK_SCHEMA_SQL)
        conn.commit()
        _SCHEMA_READY = True


def normalize_only_files(items: list[str] | None) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in items or []:
        if not isinstance(raw, str):
            raise ValueError("Each entry in only_files must be a string.")
        s = raw.strip().replace("\\", "/")
        if not s:
            continue
        if "\x00" in s:
            raise ValueError("Null bytes are not allowed in only_files.")
        if s.startswith("/") or re.match(r"^[A-Za-z]:", s):
            raise ValueError(f"Absolute paths are not allowed: {raw}")
        while s.startswith("./"):
            s = s[2:]
        parts = [p for p in s.split("/") if p]
        if not parts or any(p in (".", "..") for p in parts):
            raise ValueError(f"Invalid relative path: {raw}")
        norm = "/".join(parts)
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


def resolve_artifact_file(rel_path: str | None) -> Path | None:
    if not rel_path:
        return None
    root = Path(os.getenv("SCAN_ARTIFACTS_DIR", "/data/scans")).resolve()
    candidate = (root / rel_path).resolve()
    if not candidate.is_relative_to(root):
        return None
    if not candidate.is_file():
        return None
    return candidate


def _default_provider() -> str:
    env_p = os.getenv("AI_PROVIDER", "openrouter").strip().lower()
    return env_p if env_p in _ALLOWED_PROVIDERS else "openrouter"


def _check_provider_key(provider: str) -> None:
    if provider == "openrouter" and not os.getenv("OPENROUTER_API_KEY", "").strip():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="OPENROUTER_API_KEY is not configured.",
        )
    if provider == "gemini" and not os.getenv("GEMINI_API_KEY", "").strip():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="GEMINI_API_KEY is not configured.",
        )


@scans_router.post(
    "/{scan_id}/remediations",
    response_model=RemediationCreatedResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def create_remediation(scan_id: UUID, payload: RemediationCreate | None = None) -> RemediationCreatedResponse:
    req = payload or RemediationCreate()
    provider = req.provider or _default_provider()
    if provider not in _ALLOWED_PROVIDERS:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported provider.")
    _check_provider_key(provider)

    try:
        only_files = normalize_only_files(req.only_files)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    with get_conn() as conn:
        _ensure_schema(conn)
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT s.id, s.project_id, s.summary_json, p.repo_local_path
                FROM scans s
                JOIN projects p ON p.id = s.project_id
                WHERE s.id = %s
                """,
                (scan_id,),
            )
            scan = cur.fetchone()
            if not scan:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
            if not scan["summary_json"]:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Scan summary is not ready yet.",
                )
            if not scan["repo_local_path"]:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Remediation requires a project with repo_local_path.",
                )

            cur.execute(
                """
                SELECT id FROM remediations
                WHERE scan_id = %s AND status IN ('queued', 'running')
                LIMIT 1
                """,
                (scan_id,),
            )
            active = cur.fetchone()
            if active:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"A remediation job is already active for this scan ({active['id']}).",
                )

            cur.execute(
                """
                INSERT INTO remediations (
                    scan_id, project_id, status, provider, only_files,
                    max_retries, max_batches, include_dependencies
                )
                VALUES (%s, %s, 'queued', %s, %s, %s, %s, %s)
                RETURNING id, scan_id, status, provider, created_at
                """,
                (
                    scan_id,
                    scan["project_id"],
                    provider,
                    only_files,
                    req.max_retries,
                    req.max_batches,
                    req.include_dependencies,
                ),
            )
            row = cur.fetchone()
        conn.commit()

    return RemediationCreatedResponse(
        remediation_id=row["id"],
        scan_id=row["scan_id"],
        status=row["status"],
        provider=row["provider"],
        created_at=row["created_at"],
    )


@scans_router.get("/{scan_id}/remediations")
def list_scan_remediations(scan_id: UUID) -> list[dict]:
    with get_conn() as conn:
        _ensure_schema(conn)
        with conn.cursor() as cur:
            cur.execute("SELECT id FROM scans WHERE id = %s", (scan_id,))
            if not cur.fetchone():
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
            cur.execute(
                """
                SELECT id, scan_id, project_id, status, provider, only_files,
                       max_retries, max_batches, include_dependencies, attempts,
                       patch_available, counts_json, error_message,
                       created_at, started_at, finished_at
                FROM remediations
                WHERE scan_id = %s
                ORDER BY created_at DESC
                """,
                (scan_id,),
            )
            return cur.fetchall()


@router.get("/{remediation_id}")
def get_remediation(remediation_id: UUID) -> dict:
    with get_conn() as conn:
        _ensure_schema(conn)
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, scan_id, project_id, status, provider, only_files,
                       max_retries, max_batches, include_dependencies, attempts,
                       patch_available, counts_json, report_json, error_message,
                       created_at, started_at, finished_at
                FROM remediations
                WHERE id = %s
                """,
                (remediation_id,),
            )
            row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remediation not found.")
    return row


@router.get("/{remediation_id}/patch")
def download_remediation_patch(
    remediation_id: UUID,
    inline: bool = Query(default=False),
) -> Response:
    with get_conn() as conn:
        _ensure_schema(conn)
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, patch_available, patch_path FROM remediations WHERE id = %s",
                (remediation_id,),
            )
            row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remediation not found.")
    if not row["patch_available"]:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No patch file available for this remediation.")

    patch_file = resolve_artifact_file(row["patch_path"])
    if not patch_file:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Patch artifact not found on disk.")

    content = patch_file.read_bytes().decode("utf-8", errors="replace")
    disposition = "inline" if inline else "attachment"
    return Response(
        content=content,
        media_type="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": f'{disposition}; filename="batch_fix-{remediation_id}.patch"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/{remediation_id}/report")
def download_remediation_report(remediation_id: UUID) -> Response:
    with get_conn() as conn:
        _ensure_schema(conn)
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, report_json, report_path FROM remediations WHERE id = %s",
                (remediation_id,),
            )
            row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remediation not found.")

    if row["report_json"] is not None:
        content = json.dumps(row["report_json"], ensure_ascii=False, indent=2)
    else:
        report_file = resolve_artifact_file(row["report_path"])
        if not report_file:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remediation report not ready yet.")
        content = report_file.read_text(encoding="utf-8", errors="replace")

    return Response(
        content=content,
        media_type="application/json; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="remediation-report-{remediation_id}.json"',
            "X-Content-Type-Options": "nosniff",
        },
    )
_INLINE_SECRET_PATTERNS = (
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"AIza[0-9A-Za-z_-]{30,}"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _sanitize_feedback_reason(reason: str) -> str:
    cleaned = str(reason or "").replace("\x00", "")[:1000]
    try:
        from remediator.context_slicer import redact_secrets  # type: ignore

        cleaned, _ = redact_secrets(cleaned)
    except Exception:
        for pat in _INLINE_SECRET_PATTERNS:
            cleaned = pat.sub("<REDACTED_SECRET>", cleaned)
    return cleaned.replace("\x00", "").strip()


def _normalize_feedback_path(raw: str) -> str:
    s = str(raw or "").strip().replace("\x00", "").replace("\\", "/")
    while s.startswith("./") or s.startswith("/"):
        s = s[2:] if s.startswith("./") else s[1:]
    return s


class RemediationFeedbackCreate(BaseModel):
    decision: Literal["accepted", "rejected"]
    reason: str = Field(default="", max_length=1000)
    file_path: str | None = Field(default=None, max_length=500)
    record_key: str | None = Field(default=None, max_length=128)


@router.get("/{remediation_id}/feedback")
def list_remediation_feedback(remediation_id: UUID) -> dict:
    with get_conn() as conn:
        _ensure_schema(conn)
        with conn.cursor() as cur:
            cur.execute("SELECT id FROM remediations WHERE id = %s", (remediation_id,))
            if not cur.fetchone():
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remediation not found.")
            cur.execute(
                """
                SELECT id, record_key, remediation_id, scan_id, project_id,
                       file_path, language, route, provider, status, deterministic,
                       rule_ids, project_map_json, diff_text, diff_truncated, diff_sha256,
                       verification_json, critique_json, findings_json,
                       user_decision, decision_reason, decided_at, created_at
                FROM remediation_feedback
                WHERE remediation_id = %s
                ORDER BY file_path ASC
                """,
                (remediation_id,),
            )
            rows = cur.fetchall()
    return {"remediation_id": str(remediation_id), "count": len(rows), "items": rows}


@router.post("/{remediation_id}/feedback")
def record_remediation_feedback(remediation_id: UUID, payload: RemediationFeedbackCreate) -> dict:
    clean_reason = _sanitize_feedback_reason(payload.reason)
    clean_key = (payload.record_key or "").strip().replace("\x00", "")
    clean_fp = _normalize_feedback_path(payload.file_path or "")

    where_sql = "WHERE remediation_id = %s"
    where_params: list[Any] = [remediation_id]
    if clean_key:
        where_sql += " AND record_key = %s"
        where_params.append(clean_key)
    elif clean_fp:
        where_sql += " AND file_path = %s"
        where_params.append(clean_fp)

    params: list[Any] = [payload.decision, clean_reason, payload.decision, clean_reason] + where_params
    with get_conn() as conn:
        _ensure_schema(conn)
        with conn.cursor() as cur:
            cur.execute("SELECT id FROM remediations WHERE id = %s", (remediation_id,))
            if not cur.fetchone():
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remediation not found.")
            cur.execute(
                f"""
                UPDATE remediation_feedback
                SET user_decision = %s,
                    decision_reason = %s,
                    decided_at = now(),
                    record_json = COALESCE(record_json, '{{}}'::jsonb) || jsonb_build_object(
                        'user_decision', %s::text,
                        'decision_reason', %s::text,
                        'decided_at', to_jsonb(now())
                    )
                {where_sql}
                RETURNING id, record_key, file_path, status, user_decision, decision_reason, decided_at
                """,
                tuple(params),
            )
            updated = cur.fetchall()
            if not updated:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="No matching feedback record found for this remediation.",
                )
        conn.commit()
    return {"remediation_id": str(remediation_id), "updated": len(updated), "items": updated}
# === GITHUB_PR_ROUTES ===
from typing import Literal, Optional as _Opt
from pydantic import BaseModel as _BaseModel, Field as _Field
import github_pr as _github_pr

_GH_SCHEMA_READY = False
_GH_MIGRATION_SQL = """
ALTER TABLE projects
  ADD COLUMN IF NOT EXISTS source_url TEXT,
  ADD COLUMN IF NOT EXISTS source_commit_sha TEXT,
  ADD COLUMN IF NOT EXISTS github_installation_id BIGINT;

ALTER TABLE remediations
  ADD COLUMN IF NOT EXISTS github_repo TEXT,
  ADD COLUMN IF NOT EXISTS pr_url TEXT,
  ADD COLUMN IF NOT EXISTS pr_number INT,
  ADD COLUMN IF NOT EXISTS pr_status TEXT,
  ADD COLUMN IF NOT EXISTS pr_branch TEXT,
  ADD COLUMN IF NOT EXISTS pr_commit_sha TEXT,
  ADD COLUMN IF NOT EXISTS pr_auth_mode TEXT,
  ADD COLUMN IF NOT EXISTS issue_url TEXT,
  ADD COLUMN IF NOT EXISTS issue_number INT,
  ADD COLUMN IF NOT EXISTS issue_status TEXT;
"""


def _ensure_github_schema(conn: Any) -> None:
    global _GH_SCHEMA_READY
    if _GH_SCHEMA_READY:
        return
    with conn.cursor() as cur:
        cur.execute(_GH_MIGRATION_SQL)
    conn.commit()
    _GH_SCHEMA_READY = True


class RemediationGitHubPRRequest(_BaseModel):
    repo_url: _Opt[str] = _Field(default=None, max_length=500)
    base_branch: _Opt[str] = _Field(default=None, max_length=200)
    github_token: _Opt[str] = _Field(default=None, max_length=500)
    auth_mode: Literal["auto", "token", "app"] = "auto"
    create_issue: bool = True
    allow_public_issue_notice: bool = False
    draft: bool = False


def _default_repo_url_from_project(source_url: _Opt[str], app_context: Any) -> _Opt[str]:
    if source_url and str(source_url).strip():
        return str(source_url).strip()
    ctx = app_context if isinstance(app_context, dict) else {}
    gh_repo = str(ctx.get("github_repo") or "").strip()
    if gh_repo:
        return f"https://github.com/{gh_repo}"
    return None


@router.get("/{remediation_id}/github")
def get_remediation_github_status(remediation_id: UUID) -> dict[str, Any]:
    with get_conn() as conn:
        _ensure_schema(conn)
        _ensure_github_schema(conn)
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT r.id AS remediation_id, r.project_id, r.github_repo,
                       r.pr_url, r.pr_number, r.pr_status, r.pr_branch, r.pr_commit_sha, r.pr_auth_mode,
                       r.issue_url, r.issue_number, r.issue_status,
                       p.source_url, p.app_context
                FROM remediations r
                JOIN projects p ON p.id = r.project_id
                WHERE r.id = %s
                """,
                (remediation_id,),
            )
            row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remediation not found.")
    return {
        "remediation_id": row["remediation_id"],
        "project_id": row["project_id"],
        "github_repo": row["github_repo"],
        "default_repo_url": _default_repo_url_from_project(row["source_url"], row["app_context"]),
        "pr_url": row["pr_url"],
        "pr_number": row["pr_number"],
        "pr_status": row["pr_status"],
        "pr_branch": row["pr_branch"],
        "pr_commit_sha": row["pr_commit_sha"],
        "pr_auth_mode": row["pr_auth_mode"],
        "issue_url": row["issue_url"],
        "issue_number": row["issue_number"],
        "issue_status": row["issue_status"],
        "github_app_configured": _github_pr.is_github_app_configured(),
    }


@router.post("/{remediation_id}/create-pr")
def create_remediation_github_pr(
    remediation_id: UUID,
    payload: _Opt[RemediationGitHubPRRequest] = None,
) -> dict[str, Any]:
    req = payload or RemediationGitHubPRRequest()
    with get_conn() as conn:
        _ensure_schema(conn)
        _ensure_github_schema(conn)
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT r.id, r.scan_id, r.project_id, r.status,
                       r.patch_available, r.patch_path, r.report_path, r.report_json,
                       p.source_url, p.app_context,
                       s.coverage_warnings
                FROM remediations r
                JOIN projects p ON p.id = r.project_id
                LEFT JOIN scans s ON s.id = r.scan_id
                WHERE r.id = %s
                """,
                (remediation_id,),
            )
            row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remediation not found.")

    repo_url = (req.repo_url or "").strip() or _default_repo_url_from_project(row["source_url"], row["app_context"])
    if not repo_url:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No GitHub repository URL linked to this project. Provide repo_url in request body.",
        )

    patch_text: _Opt[str] = None
    if row["patch_available"] and row["patch_path"]:
        patch_file = resolve_artifact_file(row["patch_path"])
        if patch_file:
            patch_text = patch_file.read_text(encoding="utf-8", errors="replace")

    report_json = row["report_json"]
    if report_json is None and row["report_path"]:
        rf = resolve_artifact_file(row["report_path"])
        if rf:
            try:
                report_json = json.loads(rf.read_text(encoding="utf-8", errors="replace"))
            except json.JSONDecodeError:
                report_json = None

    ctx = row["app_context"] if isinstance(row["app_context"], dict) else {}
    base_branch = (req.base_branch or "").strip() or str(ctx.get("github_ref") or "").strip() or None
    warnings = row["coverage_warnings"] if isinstance(row["coverage_warnings"], list) else []

    try:
        # github_token is kept in memory for this request only; NEVER stored in DB or logged.
        res = _github_pr.create_pr_and_issue(
            repo_url=repo_url,
            project_id=str(row["project_id"]),
            remediation_id=str(remediation_id),
            patch_text=patch_text,
            report_json=report_json,
            coverage_warnings=warnings,
            base_branch=base_branch,
            user_token=req.github_token,
            auth_mode=req.auth_mode,
            create_issue=req.create_issue,
            allow_public_issue_notice=req.allow_public_issue_notice,
            draft=req.draft,
        )
    except _github_pr.GitHubPRError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    with get_conn() as conn:
        _ensure_github_schema(conn)
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE remediations
                SET github_repo = %s,
                    pr_url = COALESCE(%s, pr_url),
                    pr_number = COALESCE(%s, pr_number),
                    pr_status = %s,
                    pr_branch = COALESCE(%s, pr_branch),
                    pr_commit_sha = COALESCE(%s, pr_commit_sha),
                    pr_auth_mode = %s,
                    issue_url = COALESCE(%s, issue_url),
                    issue_number = COALESCE(%s, issue_number),
                    issue_status = %s
                WHERE id = %s
                """,
                (
                    res["github_repo"],
                    res["pr_url"],
                    res["pr_number"],
                    res["pr_status"],
                    res["pr_branch"],
                    res["pr_commit_sha"],
                    res["auth_mode"],
                    res["issue_url"],
                    res["issue_number"],
                    res["issue_status"],
                    remediation_id,
                ),
            )
            if res["installation_id"] is not None:
                cur.execute(
                    "UPDATE projects SET github_installation_id = %s, source_url = COALESCE(source_url, %s) WHERE id = %s",
                    (res["installation_id"], repo_url, row["project_id"]),
                )
        conn.commit()

    return {"remediation_id": str(remediation_id), **res}
