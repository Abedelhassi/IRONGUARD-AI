import json
import os
import secrets
import shutil
import tempfile
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse
from uuid import UUID, uuid4

from fastapi import APIRouter, File, Form, HTTPException, UploadFile, status
from pydantic import BaseModel, Field

from db import get_conn
from repo_importer import (
    RepoImportError,
    fetch_github_zipball,
    get_limits,
    parse_github_repo,
    safe_extract_zip,
)
from schemas import ProjectAppContextInput

router = APIRouter()

ALLOWED_APP_TYPES = {
    "auto",
    "web",
    "api",
    "mobile",
    "desktop",
    "cli",
    "infra",
    "library",
    "fullstack",
}


class GitHubImportRequest(BaseModel):
    repo_url: str = Field(min_length=3, max_length=500)
    ref: Optional[str] = Field(default=None, max_length=200)
    github_token: Optional[str] = Field(default=None, max_length=500)
    name: Optional[str] = Field(default=None, max_length=150)
    app_type: str = Field(default="auto")
    target_url: Optional[str] = Field(default=None, max_length=500)
    app_context: ProjectAppContextInput = Field(default_factory=ProjectAppContextInput)


def _uploaded_root() -> Path:
    root = Path(os.getenv("UPLOADED_REPOS_DIR", "/data/uploaded_repos")).resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def _clean_app_type(val: str) -> str:
    clean = (val or "auto").strip().lower()
    if clean not in ALLOWED_APP_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid app_type '{val}'. Allowed: {sorted(ALLOWED_APP_TYPES)}",
        )
    return clean


def _clean_target_url(val: Optional[str]) -> Optional[str]:
    clean = (val or "").strip() or None
    if not clean:
        return None
    parsed = urlparse(clean)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="target_url must be a valid http:// or https:// URL.",
        )
    return clean


def _insert_project(
    *,
    project_id: UUID,
    name: str,
    app_type: str,
    target_url: Optional[str],
    ctx_dict: dict[str, Any],
) -> dict[str, Any]:
    verify_token = secrets.token_urlsafe(24)
    repo_local_path = f"uploaded:{project_id}"
    ctx_json = json.dumps(ctx_dict, ensure_ascii=False)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO projects (id, name, app_type, target_url, repo_local_path, verify_token, app_context)
                VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb)
                RETURNING id, name, app_type, target_url, repo_local_path, verify_token, is_verified, app_context, created_at
                """,
                (project_id, name.strip(), app_type, target_url, repo_local_path, verify_token, ctx_json),
            )
            row = cur.fetchone()
        conn.commit()
    return dict(row)


@router.post("/upload-zip", status_code=status.HTTP_201_CREATED)
async def upload_zip_project(
    file: UploadFile = File(...),
    name: str = Form(default=""),
    app_type: str = Form(default="auto"),
    target_url: str = Form(default=""),
    uses_external_cdn: bool = Form(default=False),
    uses_microphone: bool = Form(default=False),
    uses_websockets: bool = Form(default=False),
    notes: str = Form(default=""),
) -> dict[str, Any]:
    filename = (file.filename or "").strip()
    if not filename.lower().endswith(".zip"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Please upload a .zip file.")

    clean_type = _clean_app_type(app_type)
    clean_url = _clean_target_url(target_url)
    proj_name = name.strip() or Path(filename).stem[:120] or "zip-project"
    limits = get_limits()

    project_id = uuid4()
    dest_dir = _uploaded_root() / str(project_id)

    with tempfile.NamedTemporaryFile(prefix="ig_zip_", suffix=".zip", delete=False) as tmp:
        tmp_path = Path(tmp.name)

    try:
        written = 0
        with open(tmp_path, "wb") as out:
            while True:
                chunk = await file.read(65536)
                if not chunk:
                    break
                written += len(chunk)
                if written > limits["max_upload_bytes"]:
                    raise RepoImportError(
                        f"ZIP file exceeds the {limits['max_upload_mb']} MB upload limit.", status_code=413
                    )
                out.write(chunk)

        if written == 0:
            raise RepoImportError("Uploaded ZIP file is empty.")

        extract_stats = safe_extract_zip(tmp_path, dest_dir)
        ctx = {
            "uses_external_cdn": uses_external_cdn,
            "uses_microphone": uses_microphone,
            "uses_websockets": uses_websockets,
            "notes": notes.strip() or None,
            "import_source": "zip_upload",
        }
        row = _insert_project(
            project_id=project_id,
            name=proj_name,
            app_type=clean_type,
            target_url=clean_url,
            ctx_dict=ctx,
        )
        row.update({"import_source": "zip_upload", **extract_stats})
        return row
    except RepoImportError as exc:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    except Exception:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise
    finally:
        await file.close()
        tmp_path.unlink(missing_ok=True)


@router.post("/import-github", status_code=status.HTTP_201_CREATED)
def import_github_project(payload: GitHubImportRequest) -> dict[str, Any]:
    clean_type = _clean_app_type(payload.app_type)
    clean_url = _clean_target_url(payload.target_url)

    try:
        owner, repo, ref = parse_github_repo(payload.repo_url, payload.ref)
    except RepoImportError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    # Token is NEVER stored in DB or logged; server env GITHUB_TOKEN is only an optional fallback.
    token = (payload.github_token or "").strip() or os.getenv("GITHUB_TOKEN", "").strip() or None
    proj_name = (payload.name or "").strip() or f"{owner}/{repo}"[:120]

    project_id = uuid4()
    dest_dir = _uploaded_root() / str(project_id)

    with tempfile.NamedTemporaryFile(prefix="ig_gh_", suffix=".zip", delete=False) as tmp:
        tmp_path = Path(tmp.name)

    try:
        gh_info = fetch_github_zipball(
            owner=owner,
            repo=repo,
            ref=ref,
            token=token,
            dest_zip=tmp_path,
        )
        extract_stats = safe_extract_zip(tmp_path, dest_dir)
        ctx = payload.app_context.model_dump()
        ctx["import_source"] = "github_api"
        ctx["github_repo"] = f"{owner}/{repo}"
        ctx["github_ref"] = gh_info["ref"]

        row = _insert_project(
            project_id=project_id,
            name=proj_name,
            app_type=clean_type,
            target_url=clean_url,
            ctx_dict=ctx,
        )
        row.update(
            {
                "import_source": "github_api",
                "github_repo": f"{owner}/{repo}",
                "github_ref": gh_info["ref"],
                "github_private": gh_info["private"],
                **extract_stats,
            }
        )
        return row
    except RepoImportError as exc:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    except Exception:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise
    finally:
        tmp_path.unlink(missing_ok=True)
