from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

import httpx
from dast_runner import run_dast
from detector import detect_project_context
from project_map import build_project_map
from sast_runner import run_sast
from summary_builder import build_summary
from triage import (
    apply_triage_rules,
    compute_security_score,
    is_blocking_coverage_warning,
    is_helper_script_path,
    match_lesson_slug,
)

_SKIP_AI_TRIAGE = {"likely_false_positive", "expected_on_local_http"}
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name, "").strip().lower()
    if not raw:
        return default
    return raw in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, *, min_value: int = 1) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
        return val if val >= min_value else default
    except ValueError:
        return default


def _env_float(name: str, default: float, *, min_value: float = 0.5) -> float:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        val = float(raw)
        return val if val >= min_value else default
    except ValueError:
        return default


def _stream_priority_key(f: dict[str, Any]) -> tuple[int, int, str]:
    triage = str(f.get("triage_status") or "").lower()
    sev = _SEV_RANK.get(str(f.get("adjusted_severity") or "").lower(), 5)
    loc = str(f.get("location") or "")
    is_helper = bool((f.get("metadata_json") or {}).get("is_helper_script")) or is_helper_script_path(loc)
    if triage == "secret_review_required":
        tier = 0
    elif sev <= 1 and not is_helper:
        tier = 1
    elif sev == 2 and not is_helper:
        tier = 2
    elif not is_helper:
        tier = 3
    else:
        tier = 4
    return (tier, sev, loc)


class _AiStreamer:
    def __init__(
        self,
        *,
        scan_id: str,
        api_url: str,
        token: str,
        enabled: bool,
        batch_size: int,
        debounce_sec: float,
        max_stream: int,
    ) -> None:
        self.scan_id = scan_id
        self.api_url = api_url.rstrip("/")
        self.token = token
        self.enabled = enabled and bool(token)
        self.batch_size = max(1, min(batch_size, 6))
        self.debounce_sec = max(0.5, debounce_sec)
        self.max_stream = max(1, max_stream)
        self._cond = threading.Condition()
        self._pending: list[dict[str, Any]] = []
        self._first_pending_mono = 0.0
        self._sent_count = 0
        self._consecutive_errors = 0
        self._stop = False
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if not self.enabled:
            return
        self._thread = threading.Thread(target=self._run, name=f"ai-stream-{self.scan_id[:8]}", daemon=True)
        self._thread.start()

    def enqueue(self, finding: dict[str, Any]) -> None:
        if not self.enabled:
            return
        if str(finding.get("triage_status") or "").lower() in _SKIP_AI_TRIAGE:
            return
        with self._cond:
            if self._stop or self._sent_count >= self.max_stream or self._consecutive_errors >= 3:
                return
            if not self._pending:
                self._first_pending_mono = time.monotonic()
            self._pending.append(finding)
            self._cond.notify()

    def finish(self, *, max_wait_sec: float = 35.0) -> None:
        if not self.enabled or not self._thread:
            return
        with self._cond:
            self._stop = True
            self._cond.notify_all()
        self._thread.join(timeout=max_wait_sec)

    def _run(self) -> None:
        headers = {"X-Internal-Token": self.token, "Content-Type": "application/json"}
        with httpx.Client(timeout=120.0) as client:
            while True:
                batch: list[dict[str, Any]] = []
                with self._cond:
                    while True:
                        if self._consecutive_errors >= 3 or self._sent_count >= self.max_stream:
                            self._pending.clear()
                            if self._stop:
                                return
                            self._cond.wait(timeout=1.0)
                            continue
                        if not self._pending:
                            if self._stop:
                                return
                            self._cond.wait(timeout=1.0)
                            continue
                        remaining_cap = self.max_stream - self._sent_count
                        waited = time.monotonic() - self._first_pending_mono
                        if self._stop or len(self._pending) >= self.batch_size or waited >= self.debounce_sec:
                            self._pending.sort(key=_stream_priority_key)
                            take = min(self.batch_size, remaining_cap, len(self._pending))
                            batch = self._pending[:take]
                            self._pending = self._pending[take:]
                            if self._pending:
                                self._first_pending_mono = time.monotonic()
                            break
                        self._cond.wait(timeout=max(0.2, self.debounce_sec - waited))

                fps = [str(f.get("fingerprint") or "") for f in batch if f.get("fingerprint")]
                if not fps:
                    continue
                try:
                    resp = client.post(
                        f"{self.api_url}/api/internal/analyze-batch",
                        headers=headers,
                        json={"scan_id": self.scan_id, "fingerprints": fps},
                    )
                    if resp.status_code == 200:
                        self._consecutive_errors = 0
                        self._sent_count += len(fps)
                    else:
                        self._consecutive_errors += 1
                        self._sent_count += len(fps)
                        print(f"[worker] AI stream batch HTTP {resp.status_code}: {resp.text[:200]}", flush=True)
                except httpx.HTTPError as exc:
                    self._consecutive_errors += 1
                    print(f"[worker] AI stream batch error: {exc}", flush=True)
                    time.sleep(1.5)


def _safe_resolve_repo(repo_local_path: str | None) -> tuple[Path | None, str | None]:
    if not repo_local_path:
        return None, None
    value = str(repo_local_path).strip()
    if not value:
        return None, None
    if value.startswith("uploaded:"):
        import uuid
        sub = value.split(":", 1)[1].strip()
        try:
            normalized_id = str(uuid.UUID(sub))
        except ValueError:
            return None, "invalid_uploaded_repo_id"
        uploaded_root = Path(os.getenv("UPLOADED_REPOS_DIR", "/data/uploaded_repos")).resolve()
        candidate = (uploaded_root / normalized_id).resolve()
        try:
            candidate.relative_to(uploaded_root)
        except ValueError:
            return None, f"repo_path_outside_allowed_root: {uploaded_root}"
        if candidate == uploaded_root or not candidate.is_dir():
            return None, f"repo_path_not_found: {candidate}"
        return candidate, None
    repos_root = Path(os.getenv("REPOS_ROOT", "/repos")).resolve()
    raw = Path(value)
    candidate = raw.resolve() if raw.is_absolute() else (repos_root / raw).resolve()
    try:
        candidate.relative_to(repos_root)
    except ValueError:
        return None, f"repo_path_outside_allowed_root: {repos_root}"
    if not candidate.is_dir():
        return None, f"repo_path_not_found: {candidate}"
    return candidate, None


def _merge_scan_stats(conn: Any, scan_id: str, patch: dict[str, Any]) -> None:
    with conn.cursor() as cur:
        cur.execute(
            """
            UPDATE scans
            SET stats_json = COALESCE(stats_json, '{}'::jsonb) || %s::jsonb
            WHERE id = %s
            """,
            (json.dumps(patch, ensure_ascii=False), scan_id),
        )
    conn.commit()


def execute_scan(conn: Any, scan_row: dict[str, Any]) -> None:
    start_mono = time.monotonic()
    scan_id = str(scan_row["id"])
    project_id = str(scan_row["project_id"])
    profile = str(scan_row.get("profile") or "auto")

    with conn.cursor() as cur:
        cur.execute(
            "SELECT id, name, app_type, target_url, repo_local_path, app_context FROM projects WHERE id = %s",
            (project_id,),
        )
        project = cur.fetchone()
        cur.execute("SELECT slug, match_keys FROM lessons")
        lessons = cur.fetchall()

    if not project:
        _finish_scan(conn, scan_id, status="failed", score=None, warnings=[], stats={}, summary=None, error_message="project_not_found")
        return

    target_url: str | None = project.get("target_url")
    repo_local_path: str | None = project.get("repo_local_path")
    existing_ctx = dict(project.get("app_context") or {})

    repo_path, repo_err = _safe_resolve_repo(repo_local_path)
    do_static = profile in ("full", "static_only") or (profile == "auto" and bool(repo_local_path))
    do_dast = profile in ("full", "dast_only", "dast_deep") or (profile == "auto" and bool(target_url))

    if profile in ("dast_only", "dast_deep") and not target_url:
        _finish_scan(conn, scan_id, status="failed", score=None, warnings=[], stats={}, summary=None, error_message=f"{profile} requires target_url")
        return
    if profile == "static_only" and repo_err:
        _finish_scan(conn, scan_id, status="failed", score=None, warnings=[], stats={}, summary=None, error_message=repo_err)
        return
    if not do_static and not do_dast:
        _finish_scan(conn, scan_id, status="failed", score=None, warnings=[], stats={}, summary=None, error_message="no target_url or repo_local_path configured")
        return

    detected = detect_project_context(repo_path, target_url=target_url, declared_app_type=project.get("app_type") or "auto")
    merged_ctx = {**existing_ctx, **detected}
    try:
        _project_map = build_project_map(
            repo_path,
            project_context=merged_ctx,
            target_url=target_url,
        )
        _pm_dir = Path(os.getenv("SCAN_ARTIFACTS_DIR", "/data/scans")) / scan_id
        _pm_dir.mkdir(parents=True, exist_ok=True)
        (_pm_dir / "project_map.json").write_text(
            json.dumps(_project_map, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    except Exception as _pm_exc:
        print(f"[worker] project_map skipped for {scan_id}: {_pm_exc}", flush=True)

    with conn.cursor() as cur:
        cur.execute(
            "UPDATE projects SET app_context = %s::jsonb, updated_at = now() WHERE id = %s",
            (json.dumps(merged_ctx, ensure_ascii=False), project_id),
        )
    conn.commit()

    api_internal_url = os.getenv("API_INTERNAL_URL", "http://api:8000").strip().rstrip("/")
    internal_token = os.getenv("AI_INTERNAL_TOKEN", "").strip().strip('"').strip("'")
    auto_ai = _env_bool("AUTO_AI_ANALYZE", True)
    stream_ai = _env_bool("AI_STREAM_FINDINGS", True) and auto_ai
    batch_size = _env_int("AI_BATCH_SIZE", 3, min_value=1)
    debounce_sec = _env_float("AI_BATCH_DEBOUNCE_SEC", 3.0, min_value=0.5)
    max_stream = _env_int("AI_DETAIL_MAX_FINDINGS", 20, min_value=1)

    streamer = _AiStreamer(
        scan_id=scan_id,
        api_url=api_internal_url,
        token=internal_token,
        enabled=stream_ai,
        batch_size=batch_size,
        debounce_sec=debounce_sec,
        max_stream=max_stream,
    )
    streamer.start()

    dedup: dict[str, dict[str, Any]] = {}
    warnings: list[dict[str, Any]] = []
    tools_done: list[str] = []
    stats: dict[str, Any] = {}
    target_is_local_http = False
    dast_unreachable = False
    error_message: str | None = None

    progress_state: dict[str, Any] = {
        "percent": 3,
        "stage": "detect",
        "stage_label": "تم اكتشاف بنية المشروع",
        "findings_count": 0,
    }
    last_flush = 0.0

    def _flush_progress(force: bool = False) -> None:
        nonlocal last_flush
        now = time.monotonic()
        if not force and (now - last_flush) < 1.0:
            return
        last_flush = now
        patch = {
            "tools_executed": list(tools_done),
            "progress": {
                **progress_state,
                "tools_executed": list(tools_done),
                "findings_count": len(dedup),
            },
        }
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE scans
                SET stats_json = COALESCE(stats_json, '{}'::jsonb) || %s::jsonb,
                    heartbeat_at = now()
                WHERE id = %s
                """,
                (json.dumps(patch, ensure_ascii=False), scan_id),
            )
        conn.commit()

    def _emit_finding(rf: dict[str, Any]) -> None:
        triaged = apply_triage_rules(rf, target_is_local_http=target_is_local_http)
        fp = triaged["fingerprint"]
        if fp in dedup:
            return
        triaged["lesson_slug"] = match_lesson_slug(triaged, lessons)
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO findings (
                    scan_id, fingerprint, source_tool, category, language,
                    rule_id, title, location, original_severity, adjusted_severity,
                    triage_status, cwe_list, metadata_json, lesson_slug
                ) VALUES (
                    %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s,
                    %s, %s, %s::jsonb, %s
                )
                ON CONFLICT (scan_id, fingerprint) DO NOTHING
                """,
                (
                    scan_id,
                    triaged["fingerprint"],
                    triaged["source_tool"],
                    triaged["category"],
                    triaged["language"],
                    triaged["rule_id"],
                    triaged["title"],
                    triaged["location"],
                    triaged["original_severity"],
                    triaged["adjusted_severity"],
                    triaged["triage_status"],
                    triaged["cwe_list"],
                    json.dumps(triaged["metadata_json"], ensure_ascii=False),
                    triaged["lesson_slug"],
                ),
            )
        conn.commit()
        dedup[fp] = triaged
        progress_state["findings_count"] = len(dedup)
        _flush_progress(force=True)
        streamer.enqueue(triaged)

    def _mark_tool_done(tool_name: str) -> None:
        if tool_name and tool_name not in tools_done:
            tools_done.append(tool_name)
        _flush_progress(force=True)

    def _set_target_info(is_local_http: bool) -> None:
        nonlocal target_is_local_http
        target_is_local_http = bool(is_local_http)

    _flush_progress(force=True)

    sast_start, sast_end = (5, 45) if (do_static and do_dast) else (5, 95)
    dast_start, dast_end = (45, 95) if (do_static and do_dast) else (5, 95)

    try:
        if do_static:
            if repo_err:
                warnings.append({"stage": "sast", "type": "repo_unavailable", "message": repo_err})
            elif repo_path:
                def _on_sast_stage(label: str, frac_pct: int) -> None:
                    clamped = max(0, min(100, int(frac_pct)))
                    progress_state["stage"] = "sast"
                    progress_state["stage_label"] = label
                    progress_state["percent"] = round(sast_start + (sast_end - sast_start) * (clamped / 100.0))
                    _flush_progress(force=True)

                sast = run_sast(
                    repo_path,
                    merged_ctx,
                    on_finding=_emit_finding,
                    on_tool_done=_mark_tool_done,
                    on_stage=_on_sast_stage,
                )
                for t in sast.get("tools_executed") or []:
                    if t not in tools_done:
                        tools_done.append(t)
                warnings.extend(sast.get("warnings") or [])
                stats["sast"] = sast.get("stats") or {}

        if not do_static and do_dast and not str(repo_local_path or "").strip():
            warnings.append({
                "stage": "sast",
                "type": "dast_only_no_source",
                "informational": True,
                "message": "DAST-only scan: no source repository was linked, so SAST, dependency (SCA), and secret scans were not run.",
            })

        if do_dast and target_url:
            progress_state["stage"] = "dast"
            progress_state["stage_label"] = "فحص الاتصال المبدئي بالموقع"
            progress_state["dast_percent"] = 0
            progress_state["percent"] = dast_start
            _flush_progress(force=True)

            def _on_dast_progress(p: dict[str, Any]) -> None:
                dast_pct = max(0, min(100, int(p.get("dast_percent", 0))))
                progress_state["stage"] = str(p.get("stage") or "dast")
                if p.get("stage_label"):
                    progress_state["stage_label"] = str(p["stage_label"])
                progress_state["dast_percent"] = dast_pct
                progress_state["percent"] = round(dast_start + (dast_end - dast_start) * (dast_pct / 100.0))
                if p.get("clear_nuclei_stats"):
                    for k in ("requests", "total_requests", "rps", "errors"):
                        progress_state.pop(k, None)
                for k in ("requests", "total_requests", "rps", "errors"):
                    if k in p and p[k] is not None:
                        progress_state[k] = int(p[k])
                _flush_progress(force=bool(p.get("force")))

            dast = run_dast(
                target_url,
                enable_zap=(profile == "dast_deep" or (profile == "full" and os.getenv("ZAP_AUTO_IN_FULL", "false").lower() == "true")),
                scan_id=scan_id,
                on_target_info=_set_target_info,
                on_finding=_emit_finding,
                on_tool_done=_mark_tool_done,
                on_progress=_on_dast_progress,
            )
            target_is_local_http = bool(dast.get("target_is_local_http"))
            for t in dast.get("tools_executed") or []:
                if t not in tools_done:
                    tools_done.append(t)
            warnings.extend(dast.get("warnings") or [])
            stats["dast"] = dast.get("stats") or {}
            if not dast.get("reachable"):
                dast_unreachable = True
                error_message = dast.get("error_message")

        final_findings = list(dedup.values())

        blocking_warnings = [w for w in warnings if is_blocking_coverage_warning(w)]
        if dast_unreachable and not (do_static and repo_path):
            status = "target_unreachable"
        elif blocking_warnings:
            status = "incomplete"
        else:
            status = "completed"

        sorted_tools = sorted(set(tools_done))
        stats["elapsed_sec"] = round(time.monotonic() - start_mono, 1)
        stats["tools_executed"] = sorted_tools
        stats["progress"] = {
            **progress_state,
            "percent": 100,
            "stage": "done",
            "stage_label": "اكتمل الفحص",
            "tools_executed": sorted_tools,
            "findings_count": len(final_findings),
        }

        score = compute_security_score(final_findings, status, warnings)
        summary = build_summary(
            scan_id=scan_id,
            project_id=project_id,
            project_name=project["name"],
            profile=profile,
            status=status,
            security_score=score,
            target_url=target_url,
            app_context=merged_ctx,
            tools_executed=sorted_tools,
            findings=final_findings,
            coverage_warnings=warnings,
            stats=stats,
            error_message=error_message,
        )

        artifacts_root = Path(os.getenv("SCAN_ARTIFACTS_DIR", "/data/scans"))
        try:
            scan_dir = artifacts_root / scan_id
            scan_dir.mkdir(parents=True, exist_ok=True)
            (scan_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
        except OSError:
            pass

        _finish_scan(conn, scan_id, status=status, score=score, warnings=warnings, stats=stats, summary=summary, error_message=error_message)
    finally:
        streamer.finish(max_wait_sec=35.0)

    if auto_ai and internal_token and status not in ("failed", "target_unreachable"):
        _merge_scan_stats(conn, scan_id, {"ai_status": "queued", "ai_error": None})
        _finalize_timeout = _env_float("AI_FINALIZE_TIMEOUT_SEC", 600.0, min_value=120.0)
        try:
            with httpx.Client(timeout=_finalize_timeout) as client:
                resp = client.post(
                    f"{api_internal_url}/api/internal/analyze-finalize",
                    headers={"X-Internal-Token": internal_token, "Content-Type": "application/json"},
                    json={"scan_id": scan_id, "force_missing": True},
                )
            if resp.status_code != 200:
                _merge_scan_stats(
                    conn,
                    scan_id,
                    {"ai_status": "failed", "ai_error": f"HTTP {resp.status_code}: {resp.text[:240]}"},
                )
        except Exception as exc:
            _merge_scan_stats(
                conn,
                scan_id,
                {"ai_status": "failed", "ai_error": str(exc)[:240]},
            )


def _finish_scan(
    conn: Any,
    scan_id: str,
    *,
    status: str,
    score: int | None,
    warnings: list[dict[str, Any]],
    stats: dict[str, Any],
    summary: dict[str, Any] | None,
    error_message: str | None,
) -> None:
    with conn.cursor() as cur:
        cur.execute(
            """
            UPDATE scans
            SET status = %s,
                security_score = %s,
                coverage_warnings = %s::jsonb,
                stats_json = COALESCE(stats_json, '{}'::jsonb) || %s::jsonb,
                summary_json = %s::jsonb,
                error_message = %s,
                finished_at = now(),
                heartbeat_at = now()
            WHERE id = %s
            """,
            (
                status,
                score,
                json.dumps(warnings, ensure_ascii=False),
                json.dumps(stats, ensure_ascii=False),
                json.dumps(summary, ensure_ascii=False) if summary is not None else None,
                error_message,
                scan_id,
            ),
        )
    conn.commit()
