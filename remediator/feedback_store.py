"""Silent, secret-redacted remediation feedback store (Phase 4).

Stdlib-only helper shared across:
  - standalone CLI runs (append-only JSONL via REMEDIATOR_FEEDBACK_PATH or output_dir/feedback.jsonl)
  - worker persistence (Postgres table `remediation_feedback` using FEEDBACK_SCHEMA_SQL)
  - API user decision recording (`accepted` / `rejected` with reason)

Every persisted record strips NUL bytes, drops known sensitive keys, and runs
`context_slicer.redact_secrets` over free-text fields and unified diffs.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .context_slicer import _compact_project_topology, redact_secrets

SCHEMA_VERSION = "1.0"
VALID_DECISIONS = frozenset({"accepted", "rejected"})
_MAX_DIFF_CHARS = 16000
_MAX_TEXT_CHARS = 2000
_MAX_PROJECT_MAP_CHARS = 4000
_MAX_FINDINGS = 40

_SENSITIVE_KEYS = frozenset({
    "api_key",
    "secret",
    "password",
    "token",
    "authorization",
    "cookie",
    "env",
    "redaction_map",
    "raw_reply",
    "raw_preview",
    "agent_thought",
})

_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_LINE_SUFFIX_RE = re.compile(r":(\d+)(?::\d+)?$")
_JSONL_LOCK = threading.Lock()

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


def _env_flag(name: str, default: bool = True) -> bool:
    raw = os.getenv(name, "").strip().lower()
    if not raw:
        return default
    return raw in {"1", "true", "yes", "on"}


def feedback_enabled() -> bool:
    """Return True when silent redacted feedback recording is enabled."""
    return _env_flag("REMEDIATOR_FEEDBACK_ENABLED", default=True)


def feedback_jsonl_path(output_dir: Path | None = None) -> Path | None:
    """Resolve JSONL path from REMEDIATOR_FEEDBACK_PATH or output_dir/feedback.jsonl."""
    raw = os.getenv("REMEDIATOR_FEEDBACK_PATH", "").strip()
    if raw:
        return Path(raw)
    if output_dir is not None:
        return Path(output_dir) / "feedback.jsonl"
    return None


def strip_nul(value: Any) -> Any:
    """Recursively strip NUL bytes so strings are safe for PostgreSQL TEXT/JSONB."""
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, list):
        return [strip_nul(v) for v in value]
    if isinstance(value, tuple):
        return [strip_nul(v) for v in value]
    if isinstance(value, dict):
        return {strip_nul(str(k)): strip_nul(v) for k, v in value.items()}
    return value


def _redact_text(text: Any, *, max_chars: int = _MAX_TEXT_CHARS) -> tuple[str, bool]:
    if text is None:
        return "", False
    cleaned = str(text).replace("\x00", "")
    truncated = len(cleaned) > max_chars
    if truncated:
        cleaned = cleaned[:max_chars]
    try:
        redacted, _ = redact_secrets(cleaned)
    except Exception:
        redacted = cleaned
    return redacted.replace("\x00", ""), truncated


def _scrub_obj(value: Any, *, max_text: int = _MAX_TEXT_CHARS) -> Any:
    if isinstance(value, str):
        red, _ = _redact_text(value, max_chars=max_text)
        return red
    if isinstance(value, list):
        return [_scrub_obj(v, max_text=max_text) for v in value]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            ks = str(k).replace("\x00", "")
            if ks.lower() in _SENSITIVE_KEYS:
                continue
            out[ks] = _scrub_obj(v, max_text=max_text)
        return out
    return value


def normalize_rel_path(path_token: str) -> str:
    s = str(path_token or "").strip().replace("\x00", "")
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        s = s[1:-1]
    s = s.split("\t", 1)[0].strip()
    if s == "/dev/null":
        return ""
    if s.startswith("a/") or s.startswith("b/"):
        s = s[2:]
    s = s.replace("\\", "/")
    while s.startswith("./") or s.startswith("/"):
        s = s[2:] if s.startswith("./") else s[1:]
    return s


def split_unified_diff_by_file(patch_text: str) -> dict[str, str]:
    """Split a combined unified diff into {normalized_rel_path: file_diff_text}."""
    if not patch_text:
        return {}
    lines = patch_text.splitlines(keepends=True)
    chunks: dict[str, str] = {}
    cur_lines: list[str] = []
    cur_path = ""
    seen_minus = False
    seen_hunk = False
    old_rem = 0
    new_rem = 0

    def flush() -> None:
        nonlocal cur_lines, cur_path, seen_minus, seen_hunk, old_rem, new_rem
        if cur_lines and cur_path:
            chunks[cur_path] = chunks.get(cur_path, "") + "".join(cur_lines)
        cur_lines = []
        cur_path = ""
        seen_minus = False
        seen_hunk = False
        old_rem = 0
        new_rem = 0

    for ln in lines:
        plain = ln.rstrip("\r\n")
        if old_rem > 0 or new_rem > 0:
            if plain.startswith(" "):
                old_rem -= 1
                new_rem -= 1
                cur_lines.append(ln)
                continue
            if plain.startswith("-"):
                old_rem -= 1
                cur_lines.append(ln)
                continue
            if plain.startswith("+"):
                new_rem -= 1
                cur_lines.append(ln)
                continue
            if plain.startswith("\\"):
                cur_lines.append(ln)
                continue
            old_rem = 0
            new_rem = 0

        if plain.startswith("diff --git "):
            flush()
            cur_lines.append(ln)
            parts = plain.split()
            if len(parts) >= 4:
                cand = normalize_rel_path(parts[-1])
                if cand:
                    cur_path = cand
            continue

        if plain.startswith("--- "):
            if seen_hunk or seen_minus:
                flush()
            seen_minus = True
            cand = normalize_rel_path(plain[4:])
            if cand and not cur_path:
                cur_path = cand
            cur_lines.append(ln)
            continue

        if plain.startswith("+++ "):
            cand = normalize_rel_path(plain[4:])
            if cand:
                cur_path = cand
            cur_lines.append(ln)
            continue

        m = _HUNK_HEADER_RE.match(plain)
        if m:
            seen_hunk = True
            old_rem = int(m.group(2)) if m.group(2) is not None else 1
            new_rem = int(m.group(4)) if m.group(4) is not None else 1
            cur_lines.append(ln)
            continue

        if cur_lines:
            cur_lines.append(ln)

    flush()
    return chunks


def _finding_line(finding: dict[str, Any]) -> int | None:
    for key in ("start_line", "line"):
        val = finding.get(key)
        if isinstance(val, int) and val > 0:
            return val
    loc = str(finding.get("location") or "")
    m = _LINE_SUFFIX_RE.search(loc)
    if m:
        try:
            ln = int(m.group(1))
            return ln if ln > 0 else None
        except ValueError:
            return None
    return None


def _compact_findings_meta(findings: list[dict[str, Any]]) -> tuple[list[str], list[dict[str, Any]]]:
    rule_ids: list[str] = []
    seen_rules: set[str] = set()
    meta: list[dict[str, Any]] = []
    for f in findings[:_MAX_FINDINGS]:
        if not isinstance(f, dict):
            continue
        rid = str(f.get("rule_id") or "").strip().replace("\x00", "")
        if rid and rid not in seen_rules:
            seen_rules.add(rid)
            rule_ids.append(rid)
        msg, _ = _redact_text(f.get("message") or "", max_chars=300)
        meta.append({
            "fingerprint": str(f.get("fingerprint") or "").replace("\x00", ""),
            "rule_id": rid,
            "source_tool": str(f.get("source_tool") or "").replace("\x00", ""),
            "severity": str(f.get("adjusted_severity") or f.get("severity") or "").replace("\x00", ""),
            "line": _finding_line(f),
            "message": msg,
        })
    rule_ids.sort()
    return rule_ids, meta


def _make_record_key(*, remediation_id: str | None, file_path: str, diff_sha256: str) -> str:
    if remediation_id:
        raw = f"{remediation_id}|{file_path}"
    else:
        raw = f"local|{file_path}|{diff_sha256[:16]}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _normalize_critique(raw_critique: Any) -> dict[str, Any] | None:
    if not isinstance(raw_critique, dict) or not raw_critique:
        return None
    verdict = str(raw_critique.get("verdict") or "").strip().lower().replace("\x00", "")
    if not verdict:
        return None
    summary, _ = _redact_text(raw_critique.get("summary") or "", max_chars=400)
    err = None
    if raw_critique.get("error"):
        err, _ = _redact_text(raw_critique.get("error"), max_chars=400)
    issues: list[str] = []
    raw_issues = raw_critique.get("issues")
    if isinstance(raw_issues, list):
        for item in raw_issues[:10]:
            txt, _ = _redact_text(item, max_chars=400)
            if txt.strip():
                issues.append(txt.strip())
    return {
        "verdict": verdict,
        "issues": issues,
        "summary": summary,
        "provider": str(raw_critique.get("provider") or "").replace("\x00", ""),
        "error": err,
    }


def _compact_pm_slice(project_map: dict[str, Any] | None, file_path: str) -> dict[str, Any] | None:
    if not isinstance(project_map, dict) or not project_map:
        return None
    pm_slice = _compact_project_topology(project_map, file_path)
    if not pm_slice:
        return None
    scrubbed = _scrub_obj(pm_slice, max_text=400)
    if len(json.dumps(scrubbed, ensure_ascii=False)) > _MAX_PROJECT_MAP_CHARS:
        cur = scrubbed.get("current_service") if isinstance(scrubbed, dict) else None
        return {"current_service": cur} if cur else {"truncated": True}
    return scrubbed


def build_feedback_record(
    *,
    file_result: dict[str, Any],
    findings: list[dict[str, Any]] | None = None,
    diff_text: str = "",
    project_map: dict[str, Any] | None = None,
    provider: str = "",
    remediation_id: str | None = None,
    scan_id: str | None = None,
    project_id: str | None = None,
    max_diff_chars: int = _MAX_DIFF_CHARS,
) -> dict[str, Any]:
    """Build a single redacted, JSONB-safe feedback record."""
    file_path = normalize_rel_path(str(file_result.get("file_path") or ""))
    eff_diff_raw = diff_text or str(file_result.get("last_attempt_diff") or "")
    red_diff, diff_truncated = _redact_text(eff_diff_raw, max_chars=max_diff_chars)
    diff_sha256 = hashlib.sha256(red_diff.encode("utf-8")).hexdigest() if red_diff else ""
    rule_ids, findings_meta = _compact_findings_meta(list(findings or []))
    pm_slice = _compact_pm_slice(project_map, file_path)
    critique = _normalize_critique(file_result.get("critic"))

    summary_txt, _ = _redact_text(file_result.get("summary") or "", max_chars=500)
    error_txt = None
    if file_result.get("error"):
        error_txt, _ = _redact_text(file_result.get("error"), max_chars=1500)

    verification = _scrub_obj({
        "syntax_tool": file_result.get("syntax_tool"),
        "security_tool": file_result.get("security_tool"),
        "findings_before": file_result.get("findings_before"),
        "findings_after": file_result.get("findings_after"),
        "required_tools": list(file_result.get("required_tools") or []),
        "review_warnings": list(file_result.get("review_warnings") or []),
        "safety_warnings": list(file_result.get("safety_warnings") or []),
        "attempts": int(file_result.get("attempts") or 0),
        "hunks_applied": int(file_result.get("hunks_applied") or 0),
        "skipped_fingerprints": list(file_result.get("skipped_fingerprints") or []),
        "notes": list(file_result.get("notes") or []),
        "summary": summary_txt,
        "error": error_txt,
    })

    eff_provider = str(file_result.get("provider") or provider or "").strip().lower().replace("\x00", "")
    record_key = _make_record_key(
        remediation_id=str(remediation_id) if remediation_id else None,
        file_path=file_path,
        diff_sha256=diff_sha256,
    )

    rec: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "event": "remediation_outcome",
        "record_key": record_key,
        "created_at": datetime.now(UTC).isoformat(),
        "remediation_id": str(remediation_id) if remediation_id else None,
        "scan_id": str(scan_id) if scan_id else None,
        "project_id": str(project_id) if project_id else None,
        "file_path": file_path,
        "language": str(file_result.get("language") or "").replace("\x00", ""),
        "route": str(file_result.get("route") or "").replace("\x00", ""),
        "provider": eff_provider,
        "status": str(file_result.get("status") or "unknown").replace("\x00", ""),
        "deterministic": bool(file_result.get("deterministic")),
        "fixer_ids": [str(x).replace("\x00", "") for x in (file_result.get("fixer_ids") or [])],
        "rule_ids": rule_ids,
        "findings": findings_meta,
        "project_map_slice": pm_slice,
        "diff": red_diff,
        "diff_truncated": diff_truncated,
        "diff_sha256": diff_sha256,
        "verification": verification,
        "critique": critique,
        "user_decision": None,
        "decision_reason": None,
        "decided_at": None,
    }
    return strip_nul(rec)


def build_feedback_records(
    *,
    report: dict[str, Any],
    patch_text: str = "",
    diffs_by_file: dict[str, str] | None = None,
    findings_by_file: dict[str, list[dict[str, Any]]] | None = None,
    project_map: dict[str, Any] | None = None,
    provider: str = "",
    remediation_id: str | None = None,
    scan_id: str | None = None,
    project_id: str | None = None,
) -> list[dict[str, Any]]:
    """Build redacted feedback records for every non-dry-run file_result in a report."""
    eff_provider = str(provider or report.get("provider") or "").strip().lower()
    if eff_provider == "dry-run":
        return []
    file_results = list(report.get("file_results") or [])
    if not file_results:
        return []

    parsed_diffs = dict(diffs_by_file or {})
    if not parsed_diffs and patch_text:
        parsed_diffs = split_unified_diff_by_file(patch_text)

    norm_diffs = {normalize_rel_path(k): v for k, v in parsed_diffs.items()}
    norm_findings = {
        normalize_rel_path(k): list(v or [])
        for k, v in (findings_by_file or {}).items()
    }

    records: list[dict[str, Any]] = []
    for fr in file_results:
        if not isinstance(fr, dict):
            continue
        if str(fr.get("status") or "").strip().lower() == "dry_run_ready":
            continue
        fp = normalize_rel_path(str(fr.get("file_path") or ""))
        if not fp:
            continue
        records.append(
            build_feedback_record(
                file_result=fr,
                findings=norm_findings.get(fp, []),
                diff_text=norm_diffs.get(fp, ""),
                project_map=project_map,
                provider=eff_provider,
                remediation_id=remediation_id,
                scan_id=scan_id,
                project_id=project_id,
            )
        )
    return records


def validate_decision(decision: str) -> str:
    val = str(decision or "").strip().lower()
    if val not in VALID_DECISIONS:
        raise ValueError(f"Invalid decision {decision!r}; expected one of {sorted(VALID_DECISIONS)}.")
    return val


def build_decision_event(*, record_key: str, decision: str, reason: str = "") -> dict[str, Any]:
    """Build a redacted append-only user decision event."""
    clean_key = str(record_key or "").strip().replace("\x00", "")
    if not clean_key:
        raise ValueError("record_key is required.")
    clean_decision = validate_decision(decision)
    clean_reason, _ = _redact_text(reason or "", max_chars=1000)
    return strip_nul({
        "schema_version": SCHEMA_VERSION,
        "event": "user_decision",
        "record_key": clean_key,
        "user_decision": clean_decision,
        "decision_reason": clean_reason,
        "decided_at": datetime.now(UTC).isoformat(),
    })


def append_jsonl(path: Path, records: list[dict[str, Any]]) -> int:
    """Append redacted JSONL records atomically per call; returns number written."""
    if not records:
        return 0
    target = Path(path)
    payload = "".join(json.dumps(strip_nul(r), ensure_ascii=False) + "\n" for r in records)
    with _JSONL_LOCK:
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(payload)
            fh.flush()
    return len(records)


def append_decision_jsonl(path: Path, *, record_key: str, decision: str, reason: str = "") -> dict[str, Any]:
    event = build_decision_event(record_key=record_key, decision=decision, reason=reason)
    append_jsonl(path, [event])
    return event


def load_feedback_records(path: Path) -> list[dict[str, Any]]:
    """Load base feedback records from JSONL, folding latest user_decision events by record_key."""
    target = Path(path)
    if not target.is_file():
        return []
    by_key: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for raw_ln in target.read_text(encoding="utf-8", errors="replace").splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        obj = json.loads(ln)
        if not isinstance(obj, dict):
            continue
        key = str(obj.get("record_key") or "").strip()
        if not key:
            continue
        if obj.get("event") == "user_decision":
            if key in by_key:
                by_key[key]["user_decision"] = obj.get("user_decision")
                by_key[key]["decision_reason"] = obj.get("decision_reason")
                by_key[key]["decided_at"] = obj.get("decided_at")
            continue
        if key not in by_key:
            order.append(key)
        by_key[key] = obj
    return [by_key[k] for k in order]
