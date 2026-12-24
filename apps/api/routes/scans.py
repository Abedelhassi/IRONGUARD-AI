from __future__ import annotations

import hmac
import json
import os
from pathlib import Path
from typing import Any
from uuid import UUID

import scans_repo
from ai_analyzer import (
    AIAnalysisConfigError,
    AIAnalysisError,
    analyze_findings_batch,
    analyze_scan_summary_bilingual,
    analyze_scan_summary_only,
    prioritize_findings,
    run_with_languages,
    select_diverse_findings,
)
from ai_postprocess import (
    attach_bilingual_cards,
    merge_bilingual_batch_results,
    merge_bilingual_report,
    resolve_uses_websockets,
    sanitize_ai_report,
    sanitize_batch_result,
)
from fastapi import APIRouter, Header, HTTPException, Query, Response, status
from schemas import (
    AnalyzeBatchRequest,
    AnalyzeBatchResponse,
    AnalyzeFinalizeRequest,
    AnalyzeResponse,
    ScanCreate,
    ScanCreatedResponse,
)

from db import get_conn

router = APIRouter()
internal_router = APIRouter()

_SKIP_AI_TRIAGE = {"likely_false_positive", "expected_on_local_http"}


def _env_int(name: str, default: int, *, min_value: int = 1) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
        return val if val >= min_value else default
    except ValueError:
        return default


def _verify_internal_token(token: str | None) -> None:
    expected = os.getenv("AI_INTERNAL_TOKEN", "").strip().strip('"').strip("'")
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="AI_INTERNAL_TOKEN is not configured.",
        )
    if not token or not hmac.compare_digest(token.strip(), expected):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid internal token.",
        )


def _save_finding_analysis(cur: Any, scan_id: UUID, item: dict[str, Any]) -> int:
    fp = item.get("fingerprint")
    if not fp:
        return 0
    explanation = {
        "title_ar": item.get("title_ar"),
        "risk_summary_ar": item.get("risk_summary_ar"),
        "likely_false_positive_reason_ar": item.get("likely_false_positive_reason_ar"),
        "manual_fix_steps_ar": item.get("manual_fix_steps_ar"),
        "caution_note_ar": item.get("caution_note_ar"),
    }
    protection_layer = item.get("protection_layer")
    explanation, protection_layer = attach_bilingual_cards(explanation, protection_layer, item)
    return scans_repo.update_finding_analysis(
        cur,
        scan_id,
        fp,
        explanation,
        protection_layer,
        item.get("lesson_slug"),
    )


def _extract_ai_model(report: Any = None, by_lang: dict[str, Any] | None = None) -> str | None:
    models: list[str] = []

    def _add(val: Any) -> None:
        if isinstance(val, str):
            s = val.strip()
            if s and s not in models:
                models.append(s)

    if isinstance(by_lang, dict):
        for _rep in by_lang.values():
            if isinstance(_rep, dict):
                _meta = _rep.get("analysis_meta")
                if isinstance(_meta, dict):
                    _add(_meta.get("model"))
    if isinstance(report, dict):
        _meta = report.get("analysis_meta")
        if isinstance(_meta, dict):
            _add(_meta.get("model"))
            for _v in _meta.values():
                if isinstance(_v, dict):
                    _add(_v.get("model"))
    return ", ".join(models) if models else None


@router.get("")
def list_scans(limit: int = 50) -> list[dict]:
    safe_limit = max(1, min(limit, 100))
    with get_conn() as conn:
        with conn.cursor() as cur:
            return scans_repo.fetch_scans(cur, safe_limit)


@router.post("", response_model=ScanCreatedResponse, status_code=status.HTTP_202_ACCEPTED)
def create_scan(payload: ScanCreate) -> ScanCreatedResponse:
    with get_conn() as conn:
        with conn.cursor() as cur:
            project = scans_repo.fetch_project_for_scan(cur, payload.project_id)
            if not project:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")

            if not project["is_verified"]:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Project must be verified first via POST /api/projects/{id}/verify.",
                )

            if payload.profile in ("dast_only", "dast_deep") and not project["target_url"]:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"{payload.profile} requires target_url.")
            if payload.profile == "static_only" and not project["repo_local_path"]:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="static_only requires repo_local_path.")

            row = scans_repo.insert_scan(cur, payload.project_id, payload.profile)
        conn.commit()

    return ScanCreatedResponse(
        scan_id=row["id"],
        status=row["status"],
        profile=row["profile"],
        created_at=row["created_at"],
    )


@router.get("/{scan_id}")
def get_scan(scan_id: UUID) -> dict:
    with get_conn() as conn:
        with conn.cursor() as cur:
            scan = scans_repo.fetch_scan_detail(cur, scan_id)
            if not scan:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
            findings = scans_repo.fetch_scan_findings(cur, scan_id)

    scan["findings"] = findings
    return scan


@router.get("/{scan_id}/summary")
def download_scan_summary(scan_id: UUID) -> Response:
    summary = None
    with get_conn() as conn:
        with conn.cursor() as cur:
            row = scans_repo.fetch_scan_summary(cur, scan_id)
            if not row:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
            summary = row["summary_json"]

    if summary is None:
        fallback_path = Path(os.getenv("SCAN_ARTIFACTS_DIR", "/data/scans")) / str(scan_id) / "summary.json"
        if fallback_path.is_file():
            content = fallback_path.read_text(encoding="utf-8")
        else:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Summary is not ready yet.")
    else:
        content = json.dumps(summary, ensure_ascii=False, indent=2)

    return Response(
        content=content,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="summary-{scan_id}.json"'},
    )


@router.post("/{scan_id}/analyze", response_model=AnalyzeResponse)
def analyze_scan(scan_id: UUID, lang: str | None = Query(default=None, pattern="^(ar|en|both)$")) -> AnalyzeResponse:
    with get_conn() as conn:
        with conn.cursor() as cur:
            scan = scans_repo.fetch_scan_for_analyze(cur, scan_id)
            if not scan:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
            if not scan["summary_json"]:
                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Scan summary is not ready yet.")
            lessons = scans_repo.fetch_lessons(cur)
            analyzed_cnt, total_cnt = scans_repo.count_ai_progress(cur, scan_id)

    scans_repo.merge_scan_stats(
        scan_id,
        {
            "ai_status": "running",
            "ai_error": None,
            "ai_analyzed_count": analyzed_cnt,
            "ai_total_count": total_cnt,
        },
    )

    try:
        report = analyze_scan_summary_bilingual(scan["summary_json"], lessons, lang=lang)
    except AIAnalysisConfigError as exc:
        scans_repo.merge_scan_stats(scan_id, {"ai_status": "failed", "ai_error": str(exc)[:300]})
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
    except AIAnalysisError as exc:
        scans_repo.merge_scan_stats(scan_id, {"ai_status": "failed", "ai_error": str(exc)[:300]})
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    updated_count = 0
    _used_model = _extract_ai_model(report)
    with get_conn() as conn:
        with conn.cursor() as cur:
            scans_repo.save_scan_ai_report(cur, scan_id, report)
            for item in report.get("top_findings") or []:
                updated_count += _save_finding_analysis(cur, scan_id, item)
            analyzed_cnt, total_cnt = scans_repo.count_ai_progress(cur, scan_id)
            patch: dict[str, Any] = {
                "ai_status": "completed",
                "ai_error": None,
                **({"ai_model": _used_model} if _used_model else {}),
                "ai_analyzed_count": analyzed_cnt,
                "ai_total_count": total_cnt,
            }
            scans_repo.merge_scan_stats_cur(cur, scan_id, patch)
        conn.commit()

    return AnalyzeResponse(scan_id=scan_id, ai_report=report, findings_updated=updated_count)


@internal_router.post("/analyze-batch", response_model=AnalyzeBatchResponse)
def analyze_batch_internal(
    payload: AnalyzeBatchRequest,
    x_internal_token: str | None = Header(default=None, alias="X-Internal-Token"),
) -> AnalyzeBatchResponse:
    _verify_internal_token(x_internal_token)
    scan_id = payload.scan_id

    with get_conn() as conn:
        with conn.cursor() as cur:
            scan = scans_repo.fetch_scan_project_context(cur, scan_id)
            if not scan:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
            rows = scans_repo.fetch_pending_findings_by_fps(cur, scan_id, payload.fingerprints)
            analyzed_before, total_cnt = scans_repo.count_ai_progress(cur, scan_id)
            lessons = scans_repo.fetch_lessons(cur)

    if not rows:
        return AnalyzeBatchResponse(
            scan_id=scan_id,
            analyzed=0,
            total_analyzed=analyzed_before,
            failed=0,
        )

    app_ctx = dict(scan.get("app_context") or {})
    app_type = str(app_ctx.get("primary_app_type") or scan.get("app_type") or "library")

    try:
        _bi_res, _bi_err = run_with_languages(lambda: analyze_findings_batch(app_ctx, rows, lessons, app_type=app_type))
        if not _bi_res:
            raise AIAnalysisError(next(iter(_bi_err.values()), "AI batch failed"))
        _ws = resolve_uses_websockets(app_ctx)
        _primary = os.getenv("AI_LANGUAGE", "ar").strip().lower()
        if _primary not in ("ar", "en"):
            _primary = "ar"
        for _lg, _bval in list(_bi_res.items()):
            _bi_res[_lg] = sanitize_batch_result(_bval, language=_lg, uses_websockets=_ws)
        batch_res = merge_bilingual_batch_results(_bi_res, primary_lang=_primary)
    except AIAnalysisConfigError as exc:
        scans_repo.merge_scan_stats(scan_id, {"ai_error": str(exc)[:300]})
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
    except AIAnalysisError as exc:
        scans_repo.merge_scan_stats(scan_id, {"ai_error": str(exc)[:300]})
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    saved = 0
    with get_conn() as conn:
        with conn.cursor() as cur:
            for item in batch_res.get("findings") or []:
                saved += _save_finding_analysis(cur, scan_id, item)
            total_analyzed, total_cnt = scans_repo.count_ai_progress(cur, scan_id)
            scans_repo.merge_scan_stats_cur(
                cur,
                scan_id,
                {
                    "ai_status": "running",
                    "ai_error": None,
                    "ai_analyzed_count": total_analyzed,
                    "ai_total_count": total_cnt,
                },
            )
        conn.commit()

    return AnalyzeBatchResponse(
        scan_id=scan_id,
        analyzed=saved,
        total_analyzed=total_analyzed,
        failed=max(0, len(rows) - saved),
    )


@internal_router.post("/analyze-finalize", response_model=AnalyzeResponse)
def analyze_finalize_internal(
    payload: AnalyzeFinalizeRequest,
    x_internal_token: str | None = Header(default=None, alias="X-Internal-Token"),
) -> AnalyzeResponse:
    _verify_internal_token(x_internal_token)
    scan_id = payload.scan_id
    batch_size = _env_int("AI_BATCH_SIZE", 3, min_value=1)
    detail_max = _env_int("AI_DETAIL_MAX_FINDINGS", 20, min_value=1)

    with get_conn() as conn:
        with conn.cursor() as cur:
            scan = scans_repo.fetch_scan_for_finalize(cur, scan_id)
            if not scan:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
            if not scan["summary_json"]:
                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Scan summary is not ready yet.")
            finding_rows = scans_repo.fetch_findings_for_finalize(cur, scan_id)
            analyzed_cnt, total_cnt = scans_repo.count_ai_progress(cur, scan_id)
            lessons = scans_repo.fetch_lessons(cur)

    scans_repo.merge_scan_stats(
        scan_id,
        {
            "ai_status": "running",
            "ai_error": None,
            "ai_analyzed_count": analyzed_cnt,
            "ai_total_count": total_cnt,
        },
    )

    app_ctx = dict(scan.get("app_context") or {})
    app_type = str(app_ctx.get("primary_app_type") or scan.get("app_type") or "library")
    backfilled = 0
    soft_error: str | None = None

    if payload.force_missing and finding_rows:
        eligible_rows = [
            r for r in prioritize_findings(finding_rows)
            if str(r.get("triage_status") or "").lower() not in _SKIP_AI_TRIAGE
        ]
        candidates = select_diverse_findings(eligible_rows, detail_max, per_rule_cap=_env_int("AI_PER_RULE_CAP", 3, min_value=1))
        missing = [r for r in candidates if not r.get("already_analyzed")]

        for i in range(0, len(missing), batch_size):
            chunk = missing[i : i + batch_size]
            try:
                _bi_res, _bi_err = run_with_languages(
                    lambda _chunk=chunk: analyze_findings_batch(app_ctx, _chunk, lessons, app_type=app_type)
                )
                if not _bi_res:
                    raise AIAnalysisError(next(iter(_bi_err.values()), "AI batch failed"))
                _ws = resolve_uses_websockets(app_ctx)
                _primary = os.getenv("AI_LANGUAGE", "ar").strip().lower()
                if _primary not in ("ar", "en"):
                    _primary = "ar"
                for _lg, _bval in list(_bi_res.items()):
                    _bi_res[_lg] = sanitize_batch_result(_bval, language=_lg, uses_websockets=_ws)
                batch_res = merge_bilingual_batch_results(_bi_res, primary_lang=_primary)
            except (AIAnalysisConfigError, AIAnalysisError) as exc:
                soft_error = str(exc)[:300]
                break

            done_fps = {str(x.get("fingerprint") or "") for x in (batch_res.get("findings") or [])}
            with get_conn() as conn:
                with conn.cursor() as cur:
                    for item in batch_res.get("findings") or []:
                        backfilled += _save_finding_analysis(cur, scan_id, item)
                    analyzed_cnt, total_cnt = scans_repo.count_ai_progress(cur, scan_id)
                    scans_repo.merge_scan_stats_cur(
                        cur,
                        scan_id,
                        {
                            "ai_status": "running",
                            "ai_analyzed_count": analyzed_cnt,
                            "ai_total_count": total_cnt,
                        },
                    )
                conn.commit()
            for r in chunk:
                if str(r.get("fingerprint") or "") in done_fps:
                    r["already_analyzed"] = True

    try:
        _sum_json = scan.get("summary_json") or {}
        _sum_warnings = _sum_json.get("coverage_warnings") or scan.get("coverage_warnings") or []
        _sum_status = _sum_json.get("status") or scan.get("status")
        _ws_sum = resolve_uses_websockets(_sum_json.get("app_context") or app_ctx, _sum_warnings)
        _primary_sum = os.getenv("AI_LANGUAGE", "ar").strip().lower()
        if _primary_sum not in ("ar", "en"):
            _primary_sum = "ar"
        _bi_sum, _bi_sum_err = run_with_languages(
            lambda: analyze_scan_summary_only(scan["summary_json"], finding_rows, lessons)
        )
        if not _bi_sum:
            _first_sum_err = next(iter(_bi_sum_err.values()), "AI summary failed")
            if "must be set" in _first_sum_err or "authentication failed" in _first_sum_err.lower():
                raise AIAnalysisConfigError(_first_sum_err)
            raise AIAnalysisError(_first_sum_err)
        for _lg, _rep in list(_bi_sum.items()):
            if isinstance(_rep, dict):
                _bi_sum[_lg] = sanitize_ai_report(
                    _rep,
                    language=_lg,
                    uses_websockets=_ws_sum,
                    scan_status=_sum_status,
                    coverage_warnings=_sum_warnings,
                )
        report = merge_bilingual_report(
            _bi_sum.get("ar"),
            _bi_sum.get("en"),
            primary_lang=_primary_sum,
            missing_languages=list(_bi_sum_err.keys()) or None,
        )
    except AIAnalysisConfigError as exc:
        scans_repo.merge_scan_stats(scan_id, {"ai_status": "failed", "ai_error": str(exc)[:300]})
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
    except AIAnalysisError as exc:
        scans_repo.merge_scan_stats(scan_id, {"ai_status": "failed", "ai_error": str(exc)[:300]})
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    with get_conn() as conn:
        with conn.cursor() as cur:
            scans_repo.save_scan_ai_report(cur, scan_id, report)
            analyzed_cnt, total_cnt = scans_repo.count_ai_progress(cur, scan_id)
            _ai_stats_patch: dict[str, Any] = {
                "ai_status": "completed",
                "ai_error": soft_error,
                "ai_analyzed_count": analyzed_cnt,
                "ai_total_count": total_cnt,
            }
            _used_model = _extract_ai_model(report, _bi_sum)
            if _used_model:
                _ai_stats_patch["ai_model"] = _used_model
            scans_repo.merge_scan_stats_cur(cur, scan_id, _ai_stats_patch)
        conn.commit()

    return AnalyzeResponse(scan_id=scan_id, ai_report=report, findings_updated=backfilled)
