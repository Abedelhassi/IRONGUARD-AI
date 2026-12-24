from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from pipeline import _safe_resolve_repo
from project_map import build_project_map

from remediator.batch_runner import run_batch_remediation
from remediator.feedback_store import (
    FEEDBACK_SCHEMA_SQL,
    build_feedback_records,
    feedback_enabled,
    normalize_rel_path,
)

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



def _strip_nul(obj):
    if isinstance(obj, str):
        return obj.replace("\x00", "<NUL>")
    if isinstance(obj, dict):
        return {_strip_nul(k): _strip_nul(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_strip_nul(x) for x in obj]
    if isinstance(obj, tuple):
        return tuple(_strip_nul(x) for x in obj)
    return obj


def _env_int(name: str, default: int, *, min_value: int = 1, max_value: int = 600) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
        return max(min_value, min(val, max_value))
    except ValueError:
        return default


def ensure_remediations_schema(conn: Any) -> None:
    with conn.cursor() as cur:
        cur.execute(REMEDIATIONS_SCHEMA_SQL)
        cur.execute(FEEDBACK_SCHEMA_SQL)
    conn.commit()


def recover_stale_remediations(conn: Any) -> None:
    with conn.cursor() as cur:
        cur.execute(
            """
            UPDATE remediations
            SET status = CASE WHEN attempts < 3 THEN 'queued' ELSE 'failed' END,
                error_message = CASE WHEN attempts < 3 THEN error_message ELSE 'worker_heartbeat_expired' END,
                worker_id = NULL,
                heartbeat_at = NULL
            WHERE status = 'running'
              AND heartbeat_at < now() - interval '15 minutes'
            """
        )
    conn.commit()


def claim_next_remediation(conn: Any, worker_id: str) -> dict[str, Any] | None:
    with conn.cursor() as cur:
        cur.execute(
            """
            WITH next_job AS (
                SELECT id FROM remediations
                WHERE status = 'queued'
                ORDER BY created_at ASC
                LIMIT 1
                FOR UPDATE SKIP LOCKED
            )
            UPDATE remediations r
            SET status = 'running',
                attempts = r.attempts + 1,
                worker_id = %s,
                started_at = COALESCE(r.started_at, now()),
                heartbeat_at = now()
            FROM next_job
            WHERE r.id = next_job.id
            RETURNING r.id, r.scan_id, r.project_id, r.provider, r.only_files,
                      r.max_retries, r.max_batches, r.include_dependencies, r.attempts
            """,
            (worker_id,),
        )
        row = cur.fetchone()
    conn.commit()
    return row


def compute_remediation_status(provider: str, report: dict[str, Any]) -> str:
    if provider == "dry-run":
        return "completed"
    file_results = report.get("file_results") or []
    counts = report.get("counts") or {}
    if not file_results:
        return "completed"
    ready = int(counts.get("ready_to_apply_files") or 0)
    already_fixed = sum(1 for r in file_results if r.get("status") == "already_fixed")
    resolved = ready + already_fixed
    if resolved >= len(file_results):
        return "completed"
    if resolved > 0:
        return "partial"
    return "failed"


def _load_or_build_project_map(
    *,
    scan_dir: Path,
    repo_path: Path,
    app_context: dict[str, Any] | None,
    target_url: str | None,
    scan_id: str,
) -> dict[str, Any] | None:
    pm_path = scan_dir / "project_map.json"
    if pm_path.is_file():
        try:
            loaded = json.loads(pm_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                return loaded
        except Exception as exc:
            print(f"[worker] Failed to read project_map.json for {scan_id}: {exc}", flush=True)

    try:
        pm = build_project_map(
            repo_path,
            project_context=app_context or {},
            target_url=target_url,
        )
        scan_dir.mkdir(parents=True, exist_ok=True)
        pm_path.write_text(json.dumps(pm, ensure_ascii=False, indent=2), encoding="utf-8")
        return pm
    except Exception as exc:
        print(f"[worker] Skipping project_map build for {scan_id}: {exc}", flush=True)
        return None


def _finish_remediation(
    conn: Any,
    remediation_id: str,
    *,
    status: str,
    patch_available: bool,
    patch_path: str | None,
    report_path: str | None,
    counts: dict[str, Any],
    report: dict[str, Any] | None,
    error_message: str | None = None,
) -> None:
    with conn.cursor() as cur:
        cur.execute(
            """
            UPDATE remediations
            SET status = %s,
                patch_available = %s,
                patch_path = %s,
                report_path = %s,
                counts_json = %s::jsonb,
                report_json = %s::jsonb,
                error_message = %s,
                worker_id = NULL,
                heartbeat_at = NULL,
                finished_at = now()
            WHERE id = %s
            """,
            (
                status,
                patch_available,
                patch_path,
                report_path,
                json.dumps(_strip_nul(counts), ensure_ascii=False, default=str),
                json.dumps(_strip_nul(report), ensure_ascii=False, default=str) if report is not None else None,
                error_message,
                remediation_id,
            ),
        )
    conn.commit()


_FB_LINE_SUFFIX_RE = re.compile(r":\d+(?::\d+)?$")


def _group_findings_by_file(findings: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for f in findings:
        if not isinstance(f, dict):
            continue
        raw_fp = str(f.get("file_path") or f.get("path") or "").strip()
        if not raw_fp:
            loc = str(f.get("location") or "").strip()
            if loc:
                raw_fp = _FB_LINE_SUFFIX_RE.sub("", loc)
        fp = normalize_rel_path(raw_fp)
        if not fp:
            continue
        grouped.setdefault(fp, []).append(f)
    return grouped


def _persist_remediation_feedback(
    conn: Any,
    *,
    remediation_id: str,
    scan_id: str,
    project_id: str,
    provider: str,
    report: dict[str, Any],
    patch_file: Path,
    findings: list[dict[str, Any]],
    project_map: dict[str, Any] | None,
) -> int:
    if not feedback_enabled():
        return 0
    if str(provider or "").strip().lower() == "dry-run":
        return 0
    try:
        patch_text = patch_file.read_text(encoding="utf-8", errors="replace") if patch_file.is_file() else ""
        records = build_feedback_records(
            report=report,
            patch_text=patch_text,
            findings_by_file=_group_findings_by_file(findings),
            project_map=project_map,
            provider=provider,
            remediation_id=remediation_id,
            scan_id=scan_id,
            project_id=project_id,
        )
        if not records:
            return 0
        with conn.cursor() as cur:
            for rec in records:
                pm_slice = rec.get("project_map_slice")
                critique = rec.get("critique")
                cur.execute(
                    """
                    INSERT INTO remediation_feedback (
                        record_key, remediation_id, scan_id, project_id,
                        file_path, language, route, provider, status, deterministic,
                        rule_ids, project_map_json, diff_text, diff_truncated, diff_sha256,
                        verification_json, critique_json, findings_json, record_json
                    ) VALUES (
                        %s, %s, %s, %s,
                        %s, %s, %s, %s, %s, %s,
                        %s::text[], %s::jsonb, %s, %s, %s,
                        %s::jsonb, %s::jsonb, %s::jsonb, %s::jsonb
                    )
                    ON CONFLICT (record_key) DO UPDATE SET
                        language = EXCLUDED.language,
                        route = EXCLUDED.route,
                        provider = EXCLUDED.provider,
                        status = EXCLUDED.status,
                        deterministic = EXCLUDED.deterministic,
                        rule_ids = EXCLUDED.rule_ids,
                        project_map_json = EXCLUDED.project_map_json,
                        diff_text = EXCLUDED.diff_text,
                        diff_truncated = EXCLUDED.diff_truncated,
                        diff_sha256 = EXCLUDED.diff_sha256,
                        verification_json = EXCLUDED.verification_json,
                        critique_json = EXCLUDED.critique_json,
                        findings_json = EXCLUDED.findings_json,
                        record_json = EXCLUDED.record_json
                    """,
                    (
                        rec["record_key"],
                        remediation_id,
                        scan_id,
                        project_id,
                        rec["file_path"],
                        rec.get("language") or None,
                        rec.get("route") or None,
                        rec.get("provider") or None,
                        rec["status"],
                        bool(rec.get("deterministic")),
                        list(rec.get("rule_ids") or []),
                        json.dumps(pm_slice, ensure_ascii=False, default=str) if pm_slice is not None else None,
                        rec.get("diff") or None,
                        bool(rec.get("diff_truncated")),
                        rec.get("diff_sha256") or None,
                        json.dumps(rec.get("verification") or {}, ensure_ascii=False, default=str),
                        json.dumps(critique, ensure_ascii=False, default=str) if critique is not None else None,
                        json.dumps(rec.get("findings") or [], ensure_ascii=False, default=str),
                        json.dumps(rec, ensure_ascii=False, default=str),
                    ),
                )
        conn.commit()
        return len(records)
    except Exception as exc:
        try:
            conn.rollback()
        except Exception:
            pass
        print(f"[feedback] warn: failed to persist remediation feedback for {remediation_id}: {exc}")
        return 0


def execute_remediation(conn: Any, job: dict[str, Any]) -> None:
    rem_id = str(job["id"])
    scan_id = str(job["scan_id"])
    project_id = str(job["project_id"])
    provider = str(job.get("provider") or "openrouter")
    only_files = list(job.get("only_files") or [])
    max_retries = int(job.get("max_retries") if job.get("max_retries") is not None else 2)
    max_batches = job.get("max_batches")
    include_dependencies = bool(job.get("include_dependencies", True))

    with conn.cursor() as cur:
        cur.execute(
            "SELECT id, summary_json, coverage_warnings FROM scans WHERE id = %s",
            (scan_id,),
        )
        scan = cur.fetchone()
        cur.execute(
            "SELECT id, target_url, repo_local_path, app_context FROM projects WHERE id = %s",
            (project_id,),
        )
        project = cur.fetchone()

    if not scan:
        raise RuntimeError(f"Scan not found: {scan_id}")
    if not project:
        raise RuntimeError(f"Project not found: {project_id}")

    summary = scan.get("summary_json")
    if not isinstance(summary, dict):
        raise RuntimeError("Scan summary_json is not ready.")

    repo_local_path: str | None = project.get("repo_local_path")
    repo_path, repo_err = _safe_resolve_repo(repo_local_path)
    if not repo_path:
        raise RuntimeError(repo_err or "Project repo_local_path is missing or invalid.")

    findings = summary.get("findings")
    if not isinstance(findings, list):
        raise RuntimeError("summary_json.findings is missing or invalid.")

    app_context = summary.get("app_context") or project.get("app_context") or {}
    coverage_warnings = summary.get("coverage_warnings")
    if not isinstance(coverage_warnings, list):
        coverage_warnings = scan.get("coverage_warnings") if isinstance(scan.get("coverage_warnings"), list) else []

    artifacts_root = Path(os.getenv("SCAN_ARTIFACTS_DIR", "/data/scans"))
    scan_dir = artifacts_root / scan_id
    out_dir = scan_dir / "remediations" / rem_id
    out_dir.mkdir(parents=True, exist_ok=True)

    pm = _load_or_build_project_map(
        scan_dir=scan_dir,
        repo_path=repo_path,
        app_context=app_context if isinstance(app_context, dict) else {},
        target_url=project.get("target_url"),
        scan_id=scan_id,
    )

    max_workers = _env_int("REMEDIATOR_MAX_WORKERS", 1, min_value=1, max_value=4)
    timeout = _env_int("REMEDIATOR_TIMEOUT_SEC", 180, min_value=30, max_value=600)

    # IMPORTANT: apply_changes is hardcoded to False inside the worker container (/repos is :ro).
    report = run_batch_remediation(
        repo_root=repo_path,
        findings=findings,
        app_context=app_context if isinstance(app_context, dict) else {},
        coverage_warnings=coverage_warnings,
        provider=provider,
        output_dir=out_dir,
        max_retries=max_retries,
        max_workers=max_workers,
        include_dependencies=include_dependencies,
        run_security_verify=True,
        apply_changes=False,
        auto_yes=False,
        keep_sandbox=False,
        timeout=timeout,
        only_files=only_files or None,
        max_batches=int(max_batches) if max_batches is not None else None,
        project_map=pm,
    )

    patch_file = out_dir / "batch_fix.patch"
    report_file = out_dir / "remediation_report.json"

    patch_available = patch_file.is_file() and patch_file.stat().st_size > 0
    patch_rel = f"{scan_id}/remediations/{rem_id}/batch_fix.patch" if patch_available else None
    report_rel = f"{scan_id}/remediations/{rem_id}/remediation_report.json" if report_file.is_file() else None

    counts = report.get("counts") if isinstance(report.get("counts"), dict) else {}
    final_status = compute_remediation_status(provider, report)

    _finish_remediation(
        conn,
        rem_id,
        status=final_status,
        patch_available=patch_available,
        patch_path=patch_rel,
        report_path=report_rel,
        counts=counts,
        report=report,
        error_message=None,
    )
    _persist_remediation_feedback(
        conn,
        remediation_id=rem_id,
        scan_id=scan_id,
        project_id=project_id,
        provider=provider,
        report=report,
        patch_file=patch_file,
        findings=findings,
        project_map=pm if isinstance(pm, dict) else None,
    )
