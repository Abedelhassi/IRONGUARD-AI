from __future__ import annotations

from collections import Counter
from typing import Any

from triage import SEVERITY_ORDER


def build_summary(
    *,
    scan_id: str,
    project_id: str,
    project_name: str,
    profile: str,
    status: str,
    security_score: int | None,
    target_url: str | None,
    app_context: dict[str, Any],
    tools_executed: list[str],
    findings: list[dict[str, Any]],
    coverage_warnings: list[dict[str, Any]],
    stats: dict[str, Any],
    error_message: str | None = None,
) -> dict[str, Any]:
    severity_counts = {sev: 0 for sev in SEVERITY_ORDER}
    triage_counts: Counter[str] = Counter()
    compact_findings: list[dict[str, Any]] = []

    for f in findings:
        sev = str(f.get("adjusted_severity", "info"))
        if sev in severity_counts:
            severity_counts[sev] += 1
        triage_counts[str(f.get("triage_status", "code_review"))] += 1
        compact_findings.append(
            {
                "fingerprint": f["fingerprint"],
                "source_tool": f["source_tool"],
                "category": f.get("category", "sast"),
                "language": f.get("language"),
                "rule_id": f["rule_id"],
                "title": f["title"],
                "location": f["location"],
                "original_severity": f["original_severity"],
                "adjusted_severity": f["adjusted_severity"],
                "triage_status": f["triage_status"],
                "cwe_list": f.get("cwe_list", []),
                "lesson_slug": f.get("lesson_slug"),
                "metadata": f.get("metadata_json", {}),
            }
        )

    sev_rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    compact_findings.sort(
        key=lambda x: (sev_rank.get(x["adjusted_severity"], 9), x["source_tool"], x["location"])
    )

    return {
        "schema_version": "2.0",
        "scan_id": scan_id,
        "project_id": project_id,
        "project_name": project_name,
        "profile": profile,
        "status": status,
        "security_score": security_score,
        "app_type": app_context.get("primary_app_type", "library"),
        "target_url": target_url,
        "app_context": {
            "primary_app_type": app_context.get("primary_app_type", "library"),
            "detected_app_types": app_context.get("detected_app_types", []),
            "detected_languages": app_context.get("detected_languages", []),
            "detected_frameworks": app_context.get("detected_frameworks", []),
            "detected_manifests_count": len(app_context.get("detected_manifests", [])),
            "file_count_scanned": app_context.get("file_count_scanned", 0),
            "uses_external_cdn": bool(app_context.get("uses_external_cdn", False)),
            "uses_microphone": bool(app_context.get("uses_microphone", False)),
            "uses_websockets": bool(app_context.get("uses_websockets", False)),
        },
        "tools_executed": tools_executed,
        "total_findings": len(compact_findings),
        "severity_counts": severity_counts,
        "triage_counts": dict(sorted(triage_counts.items())),
        "coverage_warnings": coverage_warnings,
        "stats": stats,
        "error_message": error_message,
        "findings": compact_findings,
    }