"""Data-access layer (PostgreSQL/psycopg) for scans, findings, and lessons."""

from __future__ import annotations

import json
from typing import Any
from uuid import UUID

from db import get_conn


def fetch_scans(cur: Any, limit: int) -> list[dict[str, Any]]:
    cur.execute(
        """
        SELECT s.id, s.project_id, p.name AS project_name, p.app_type,
               s.profile, s.status, s.security_score, s.coverage_warnings,
               s.created_at, s.started_at, s.finished_at
        FROM scans s
        JOIN projects p ON p.id = s.project_id
        ORDER BY s.created_at DESC
        LIMIT %s
        """,
        (limit,),
    )
    return cur.fetchall()


def fetch_project_for_scan(cur: Any, project_id: UUID) -> dict[str, Any] | None:
    cur.execute(
        "SELECT id, target_url, repo_local_path, is_verified FROM projects WHERE id = %s",
        (project_id,),
    )
    return cur.fetchone()


def insert_scan(cur: Any, project_id: UUID, profile: str) -> dict[str, Any]:
    cur.execute(
        """
        INSERT INTO scans (project_id, profile, status)
        VALUES (%s, %s, 'queued')
        RETURNING id, status, profile, created_at
        """,
        (project_id, profile),
    )
    return cur.fetchone()


def fetch_scan_detail(cur: Any, scan_id: UUID) -> dict[str, Any] | None:
    cur.execute(
        """
        SELECT s.id, s.project_id, p.name AS project_name, p.app_type, p.target_url,
               p.repo_local_path, p.app_context,
               s.profile, s.status, s.security_score, s.coverage_warnings,
               s.stats_json, s.summary_json, s.ai_report_json, s.error_message,
               s.created_at, s.started_at, s.finished_at
        FROM scans s
        JOIN projects p ON p.id = s.project_id
        WHERE s.id = %s
        """,
        (scan_id,),
    )
    return cur.fetchone()


def fetch_scan_findings(cur: Any, scan_id: UUID) -> list[dict[str, Any]]:
    cur.execute(
        """
        SELECT id, fingerprint, source_tool, category, language, rule_id, title,
               location, original_severity, adjusted_severity, triage_status,
               cwe_list, metadata_json, lesson_slug, ai_explanation_json,
               protection_layer_json
        FROM findings
        WHERE scan_id = %s
        ORDER BY
            CASE adjusted_severity
                WHEN 'critical' THEN 0
                WHEN 'high' THEN 1
                WHEN 'medium' THEN 2
                WHEN 'low' THEN 3
                ELSE 4
            END,
            source_tool, location
        """,
        (scan_id,),
    )
    return cur.fetchall()


def fetch_scan_summary(cur: Any, scan_id: UUID) -> dict[str, Any] | None:
    cur.execute("SELECT summary_json FROM scans WHERE id = %s", (scan_id,))
    return cur.fetchone()


def fetch_scan_for_analyze(cur: Any, scan_id: UUID) -> dict[str, Any] | None:
    cur.execute("SELECT id, status, summary_json FROM scans WHERE id = %s", (scan_id,))
    return cur.fetchone()


def fetch_scan_project_context(cur: Any, scan_id: UUID) -> dict[str, Any] | None:
    cur.execute(
        """
        SELECT s.id, p.app_type, p.app_context
        FROM scans s
        JOIN projects p ON p.id = s.project_id
        WHERE s.id = %s
        """,
        (scan_id,),
    )
    return cur.fetchone()


def fetch_scan_for_finalize(cur: Any, scan_id: UUID) -> dict[str, Any] | None:
    cur.execute(
        """
        SELECT s.id, s.summary_json, p.app_type, p.app_context
        FROM scans s
        JOIN projects p ON p.id = s.project_id
        WHERE s.id = %s
        """,
        (scan_id,),
    )
    return cur.fetchone()


def fetch_pending_findings_by_fps(
    cur: Any,
    scan_id: UUID,
    fingerprints: list[str],
) -> list[dict[str, Any]]:
    cur.execute(
        """
        SELECT fingerprint, source_tool, category, language, rule_id, title,
               location, adjusted_severity, triage_status, cwe_list,
               metadata_json, lesson_slug
        FROM findings
        WHERE scan_id = %s
          AND fingerprint = ANY(%s)
          AND ai_explanation_json IS NULL
        """,
        (scan_id, fingerprints),
    )
    return cur.fetchall()


def fetch_findings_for_finalize(cur: Any, scan_id: UUID) -> list[dict[str, Any]]:
    cur.execute(
        """
        SELECT fingerprint, source_tool, category, language, rule_id, title,
               location, adjusted_severity, triage_status, cwe_list,
               metadata_json, lesson_slug,
               (ai_explanation_json IS NOT NULL) AS already_analyzed
        FROM findings
        WHERE scan_id = %s
        """,
        (scan_id,),
    )
    return cur.fetchall()


def fetch_lessons(cur: Any) -> list[dict[str, Any]]:
    cur.execute("SELECT slug, title_ar, applies_to, match_keys FROM lessons ORDER BY slug")
    return cur.fetchall()


def update_finding_analysis(
    cur: Any,
    scan_id: UUID,
    fingerprint: str,
    explanation: dict[str, Any],
    protection_layer: Any,
    lesson_slug: str | None,
) -> int:
    cur.execute(
        """
        UPDATE findings
        SET ai_explanation_json = %s::jsonb,
            protection_layer_json = %s::jsonb,
            lesson_slug = COALESCE(%s, lesson_slug)
        WHERE scan_id = %s AND fingerprint = %s
        """,
        (
            json.dumps(explanation, ensure_ascii=False),
            json.dumps(protection_layer, ensure_ascii=False) if protection_layer else None,
            lesson_slug,
            scan_id,
            fingerprint,
        ),
    )
    return cur.rowcount


def count_ai_progress(cur: Any, scan_id: UUID) -> tuple[int, int]:
    cur.execute(
        """
        SELECT COUNT(*) FILTER (WHERE ai_explanation_json IS NOT NULL) AS analyzed,
               COUNT(*) AS total
        FROM findings
        WHERE scan_id = %s
        """,
        (scan_id,),
    )
    row = cur.fetchone() or {}
    return int(row.get("analyzed") or 0), int(row.get("total") or 0)


def save_scan_ai_report(cur: Any, scan_id: UUID, report: dict[str, Any]) -> None:
    cur.execute(
        "UPDATE scans SET ai_report_json = %s::jsonb WHERE id = %s",
        (json.dumps(report, ensure_ascii=False), scan_id),
    )


def merge_scan_stats_cur(cur: Any, scan_id: UUID, patch: dict[str, Any]) -> None:
    cur.execute(
        """
        UPDATE scans
        SET stats_json = COALESCE(stats_json, '{}'::jsonb) || %s::jsonb
        WHERE id = %s
        """,
        (json.dumps(patch, ensure_ascii=False), scan_id),
    )


def merge_scan_stats(scan_id: UUID, patch: dict[str, Any]) -> None:
    with get_conn() as conn:
        with conn.cursor() as cur:
            merge_scan_stats_cur(cur, scan_id, patch)
        conn.commit()
