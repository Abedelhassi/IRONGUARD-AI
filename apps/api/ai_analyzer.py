from __future__ import annotations

import contextvars
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, TypeVar

from ai_postprocess import (
    build_strict_rules_appendix,
    merge_bilingual_report,
    resolve_uses_websockets,
    sanitize_ai_report,
    sanitize_context_for_ai,
)
from pydantic import BaseModel, ValidationError
from schemas import ArabicScanReport, FindingBatchReport, SummaryOnlyReport

TModel = TypeVar("TModel", bound=BaseModel)

SAFE_METADATA_KEYS = {
    "package",
    "range",
    "fix_available",
    "major_bump",
    "installed",
    "fixed",
    "fix_versions",
    "framework",
    "platform",
    "http_status",
    "matcher",
    "confidence",
    "category",
    "impact",
    "likelihood",
    "test_name",
    "commit_prefix",
    "is_helper_script",
    "is_direct",
}

SAFE_CONTEXT_KEYS = {
    "primary_app_type",
    "detected_app_types",
    "detected_languages",
    "detected_frameworks",
    "detected_manifests_count",
    "file_count_scanned",
    "uses_external_cdn",
    "uses_microphone",
    "uses_websockets",
}

_SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

_VALID_TARGET_TYPES = {"web", "api", "mobile", "desktop", "cli", "infra", "library", "fullstack"}
_TARGET_TYPE_FALLBACK = {
    "backend": "api",
    "frontend": "web",
    "website": "web",
    "server": "api",
    "infrastructure": "infra",
    "docker": "infra",
    "nginx": "infra",
    "script": "cli",
    "app": "fullstack",
}

_NULL_TOKENS = {"null", "none", "n/a", "na", "undefined", "—", "-", "nil"}

_HELPER_DIRS = {
    "scripts",
    "tools",
    "tests",
    "test",
    "__tests__",
    "docs",
    "examples",
    "fixtures",
    "benchmarks",
}
_HELPER_NAME_RE = re.compile(
    r"^(?:(?:export|scan|rank)_.*\.(?:cjs|js|mjs|ts|tsx|jsx|py)|.*\.(?:test|spec)\.(?:cjs|js|mjs|ts|tsx|jsx|py))$",
    re.IGNORECASE,
)
_HIGH_SIGNAL_TOKENS = (
    "cors",
    "wildcard-cors",
    "nginx",
    "h2c",
    "b104",
    "0.0.0.0",
    "path-traversal",
    "ssrf",
    "auth",
    "idor",
    "sqli",
    "xss",
    "command-injection",
)



def _load_system_prompt(filename: str) -> str:
    here = Path(__file__).resolve().parent
    candidates = [here / "content" / "prompts" / filename]
    if len(here.parents) >= 2:
        candidates.append(here.parents[1] / "content" / "prompts" / filename)
    for path in candidates:
        if path.is_file():
            return path.read_text(encoding="utf-8")
    raise FileNotFoundError(
        f"System prompt '{filename}' not found in: {[str(c) for c in candidates]}"
    )


SYSTEM_PROMPT_AR = _load_system_prompt("ai_analyzer_ar.md")
SYSTEM_PROMPT_EN = _load_system_prompt("ai_analyzer_en.md")


class AIAnalysisConfigError(RuntimeError):
    pass


class AIAnalysisError(RuntimeError):
    pass


class _OpenRouterHTTPError(RuntimeError):
    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(f"OpenRouter HTTP {status_code}: {detail}")
        self.status_code = status_code
        self.detail = detail


def _env_int(name: str, default: int, *, min_value: int = 1) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
        return val if val >= min_value else default
    except ValueError:
        return default


def _is_helper_script_path(location: str) -> bool:
    file_part = str(location or "").split("#", 1)[0].split(":", 1)[0].replace("\\", "/").lstrip("./")
    if not file_part:
        return False
    parts = [p.lower() for p in file_part.split("/") if p]
    if any(seg in _HELPER_DIRS for seg in parts[:-1]):
        return True
    if parts and _HELPER_NAME_RE.match(parts[-1]):
        return True
    return False


def _extract_meta_dict(finding: dict[str, Any]) -> dict[str, Any]:
    if isinstance(finding.get("metadata"), dict):
        return finding["metadata"]
    if isinstance(finding.get("metadata_json"), dict):
        return finding["metadata_json"]
    return {}


def _finding_priority_key(f: dict[str, Any]) -> tuple[int, int, str, str]:
    triage = str(f.get("triage_status") or "").lower()
    sev = _SEVERITY_ORDER.get(str(f.get("adjusted_severity") or "").lower(), 5)
    loc = str(f.get("location") or "")
    rule = str(f.get("rule_id") or "").lower()
    title = str(f.get("title") or "").lower()
    meta = _extract_meta_dict(f)
    is_helper = bool(meta.get("is_helper_script")) or _is_helper_script_path(loc)

    if triage == "secret_review_required":
        tier = 0
    elif sev == 0:
        tier = 1 if not is_helper else 2
    elif sev == 1:
        tier = 1 if not is_helper else 3
    elif sev == 2 and not is_helper and (
        triage in {"action_required", "action_required_infra", "high_priority_review"}
        or any(k in rule or k in title or k in loc.lower() for k in _HIGH_SIGNAL_TOKENS)
    ):
        tier = 2
    elif not is_helper and triage not in {"likely_false_positive", "expected_on_local_http"}:
        tier = 3
    elif is_helper:
        tier = 4
    else:
        tier = 5
    return (tier, sev, loc, rule)


def prioritize_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted([f for f in findings if isinstance(f, dict)], key=_finding_priority_key)


def _rule_group_key(f: dict[str, Any]) -> tuple[str, str]:
    return (
        str(f.get("source_tool") or "").strip().lower(),
        str(f.get("rule_id") or "").strip().lower(),
    )


def select_diverse_findings(
    findings: list[dict[str, Any]],
    max_findings: int,
    *,
    per_rule_cap: int = 3,
) -> list[dict[str, Any]]:
    """Select up to max_findings preserving tier-0 secrets and maximizing distinct rule coverage."""
    limit = max(0, int(max_findings))
    if limit == 0:
        return []
    ranked = prioritize_findings(findings)
    if len(ranked) <= limit:
        return ranked

    selected: list[dict[str, Any]] = []
    selected_ids: set[int] = set()
    remaining: list[dict[str, Any]] = []
    for f in ranked:
        if _finding_priority_key(f)[0] == 0 and len(selected) < limit:
            selected.append(f)
            selected_ids.add(id(f))
        else:
            remaining.append(f)

    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    group_order: list[tuple[str, str]] = []
    for f in remaining:
        gk = _rule_group_key(f)
        if gk not in groups:
            groups[gk] = []
            group_order.append(gk)
        groups[gk].append(f)

    cap = max(1, int(per_rule_cap))
    for round_idx in range(cap):
        if len(selected) >= limit:
            break
        for gk in group_order:
            if len(selected) >= limit:
                break
            bucket = groups[gk]
            if round_idx < len(bucket):
                item = bucket[round_idx]
                if id(item) not in selected_ids:
                    selected.append(item)
                    selected_ids.add(id(item))

    if len(selected) < limit:
        for f in ranked:
            if len(selected) >= limit:
                break
            if id(f) not in selected_ids:
                selected.append(f)
                selected_ids.add(id(f))

    return selected


def _build_omitted_summary(omitted: list[dict[str, Any]], *, top_n: int = 15) -> dict[str, Any]:
    by_severity: dict[str, int] = {}
    by_triage: dict[str, int] = {}
    by_tool: dict[str, int] = {}
    rule_counts: dict[tuple[str, str], dict[str, Any]] = {}

    for f in omitted:
        sev = str(f.get("adjusted_severity") or f.get("severity") or "unknown").strip().lower()
        triage = str(f.get("triage_status") or "unknown").strip().lower()
        tool = str(f.get("source_tool") or "unknown").strip().lower()
        rid = str(f.get("rule_id") or "unknown").strip()

        by_severity[sev] = by_severity.get(sev, 0) + 1
        by_triage[triage] = by_triage.get(triage, 0) + 1
        by_tool[tool] = by_tool.get(tool, 0) + 1

        rk = (tool, rid)
        entry = rule_counts.get(rk)
        if entry is None:
            rule_counts[rk] = {"source_tool": tool, "rule_id": rid, "count": 1, "severity": sev}
        else:
            entry["count"] += 1

    top_rules = sorted(
        rule_counts.values(),
        key=lambda x: (-x["count"], _SEVERITY_ORDER.get(x["severity"], 5), x["source_tool"], x["rule_id"]),
    )[:top_n]
    return {
        "count": len(omitted),
        "by_severity": by_severity,
        "by_triage": by_triage,
        "by_tool": by_tool,
        "top_rules": top_rules,
    }


def _clean_nullable_str(val: Any) -> str | None:
    if val is None:
        return None
    s = str(val).strip()
    if not s or s.lower() in _NULL_TOKENS:
        return None
    return s


def _normalize_target_type(val: Any) -> str:
    s = str(val or "").strip().lower()
    if s in _VALID_TARGET_TYPES:
        return s
    return _TARGET_TYPE_FALLBACK.get(s, "fullstack")


_LANGUAGE_OVERRIDE: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "ironguard_ai_language_override", default=None
)

def _effective_language() -> str:
    ov = _LANGUAGE_OVERRIDE.get()
    if ov in {"ar", "en"}:
        return ov
    raw = os.getenv("AI_LANGUAGE", "ar")
    return raw if raw in {"ar", "en"} else "ar"

def _resolve_target_languages(requested: str | None = None) -> list[str]:
    if requested in {"ar", "en"}:
        return [requested]
    primary = _effective_language()
    if requested == "both":
        return [primary, "en" if primary == "ar" else "ar"]
    bilingual = os.getenv("AI_BILINGUAL", "true").strip().lower() in {"1", "true", "yes", "on"}
    if bilingual:
        return [primary, "en" if primary == "ar" else "ar"]
    return [primary]

def _build_system_prompt(language: str, model_cls: type[BaseModel], *, include_schema: bool, task_hint: str = "") -> str:
    base = (SYSTEM_PROMPT_AR if language == "ar" else SYSTEM_PROMPT_EN) + build_strict_rules_appendix(language)
    parts = [base]
    if task_hint:
        parts.append(task_hint)
    if include_schema:
        schema_json = json.dumps(model_cls.model_json_schema(), ensure_ascii=False)
        parts.append("Exact JSON Schema to follow (keep every property name verbatim):\n" + schema_json)
    if language == "en":
        parts.append(
            "CRITICAL OUTPUT LANGUAGE: Write EVERY text value strictly in ENGLISH. "
            "Although JSON property keys end with '_ar' for backward compatibility, "
            "DO NOT put Arabic words or Arabic characters in any value."
        )
    else:
        parts.append(
            "قاعدة اللغة الإلزامية: اكتب جميع القيم النصية باللغة العربية الفصيحة السليمة فقط "
            "دون خلط كلمات إنجليزية عادية (أبقِ فقط أسماء الملفات والمسارات والأوامر والترويسات وCWE والحزم بالحروف اللاتينية)."
        )
    return "\n\n".join(parts)


def _strip_reasoning_and_fences(raw_text: str) -> str:
    text = raw_text.lstrip("\ufeff").strip()
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.IGNORECASE | re.DOTALL).strip()
    text = re.sub(r"<thought>.*?</thought>", "", text, flags=re.IGNORECASE | re.DOTALL).strip()

    fence_match = re.search(r"```(?:json)?\s*(.*?)\s*```", text, flags=re.IGNORECASE | re.DOTALL)
    if fence_match and "{" in fence_match.group(1):
        return fence_match.group(1).strip()
    return text


def _extract_json_object(raw_text: str) -> str:
    text = _strip_reasoning_and_fences(raw_text)
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return text
    except json.JSONDecodeError:
        pass

    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        return text[start : end + 1]
    return text


def _sanitize_finding_item(item: Any, valid_slugs: set[str]) -> None:
    if not isinstance(item, dict):
        return
    steps = item.get("manual_fix_steps_ar")
    if isinstance(steps, list):
        cleaned_steps = [s for s in (_clean_nullable_str(x) for x in steps) if s]
        item["manual_fix_steps_ar"] = cleaned_steps[:5]
    item["likely_false_positive_reason_ar"] = _clean_nullable_str(item.get("likely_false_positive_reason_ar"))
    item["caution_note_ar"] = _clean_nullable_str(item.get("caution_note_ar"))
    slug = _clean_nullable_str(item.get("lesson_slug"))
    item["lesson_slug"] = slug if slug in valid_slugs else None

    pl = item.get("protection_layer")
    if isinstance(pl, dict):
        pl["target_type"] = _normalize_target_type(pl.get("target_type"))
        pl["config_or_rule_snippet"] = _clean_nullable_str(pl.get("config_or_rule_snippet"))


def _sanitize_report_dict(data: Any, valid_slugs: set[str], model_cls: type[BaseModel]) -> Any:
    if not isinstance(data, dict):
        return data
    if "coverage_notice_ar" in data:
        data["coverage_notice_ar"] = _clean_nullable_str(data.get("coverage_notice_ar"))
    if model_cls is FindingBatchReport and "findings" not in data and isinstance(data.get("top_findings"), list):
        data["findings"] = data["top_findings"]
    for key in ("top_findings", "findings"):
        items = data.get(key)
        if isinstance(items, list):
            for item in items:
                _sanitize_finding_item(item, valid_slugs)
    if isinstance(data.get("priority_order"), list):
        data["priority_order"] = [str(x).strip() for x in data["priority_order"] if _clean_nullable_str(x)]
    return data


def _validate_model_from_text(raw_text: str, model_cls: type[TModel], valid_slugs: set[str]) -> dict[str, Any]:
    cleaned = _extract_json_object(raw_text)
    parsed = json.loads(cleaned)
    parsed = _sanitize_report_dict(parsed, valid_slugs, model_cls)
    validated = model_cls.model_validate(parsed)
    return validated.model_dump(mode="json")


def _compact_finding(f: dict[str, Any], *, include_analyzed_flag: bool = False) -> dict[str, Any]:
    raw_meta = _extract_meta_dict(f)
    safe_meta = {k: raw_meta[k] for k in SAFE_METADATA_KEYS if k in raw_meta}
    loc = str(f.get("location") or "")[:300]
    if _is_helper_script_path(loc):
        safe_meta["is_helper_script"] = True
    out: dict[str, Any] = {
        "fingerprint": str(f.get("fingerprint") or ""),
        "source_tool": f.get("source_tool"),
        "category": f.get("category"),
        "language": f.get("language"),
        "rule_id": f.get("rule_id"),
        "title": str(f.get("title") or "")[:250],
        "location": loc,
        "adjusted_severity": f.get("adjusted_severity"),
        "triage_status": f.get("triage_status"),
        "cwe_list": (f.get("cwe_list") or [])[:10],
        "lesson_slug": f.get("lesson_slug"),
        "metadata": safe_meta,
    }
    if include_analyzed_flag:
        out["already_analyzed"] = bool(f.get("already_analyzed"))
    return out


def _safe_lessons_list(available_lessons: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "slug": lesson["slug"],
            "title_ar": lesson["title_ar"],
            "applies_to": lesson.get("applies_to") or ["all"],
            "match_keys": lesson.get("match_keys") or [],
        }
        for lesson in available_lessons
    ]


def _safe_warnings_list(summary_json: dict[str, Any]) -> list[dict[str, Any]]:
    safe_warnings: list[dict[str, Any]] = []
    for w in (summary_json.get("coverage_warnings") or [])[:25]:
        if not isinstance(w, dict):
            continue
        item: dict[str, Any] = {
            "stage": w.get("stage"),
            "type": w.get("type"),
            "path": w.get("path"),
            "language": w.get("language"),
            "message": str(w.get("message") or "")[:240],
        }
        if w.get("informational") is True or str(w.get("type") or "").strip().lower() == "dast_only_no_source":
            item["informational"] = True
        safe_warnings.append(item)
    return safe_warnings


def build_redacted_ai_payload(
    summary_json: dict[str, Any],
    available_lessons: list[dict[str, Any]],
    *,
    max_findings: int = 40,
    detail_max_findings: int = 20,
    analyzed_fps: set[str] | None = None,
) -> dict[str, Any]:
    raw_ctx = summary_json.get("app_context") if isinstance(summary_json.get("app_context"), dict) else {}
    safe_warnings = _safe_warnings_list(summary_json)
    safe_ctx = sanitize_context_for_ai(raw_ctx, SAFE_CONTEXT_KEYS, summary_json.get("coverage_warnings"))

    ranked = prioritize_findings(summary_json.get("findings") or [])
    total_findings = int(summary_json.get("total_findings", len(ranked)))
    per_rule_cap = _env_int("AI_PER_RULE_CAP", 3, min_value=1)
    included = select_diverse_findings(ranked, max_findings, per_rule_cap=per_rule_cap)
    included_ids = {id(f) for f in included}
    omitted_items = [f for f in ranked if id(f) not in included_ids]
    omitted_summary = _build_omitted_summary(omitted_items)
    distinct_rules_total = len({_rule_group_key(f) for f in ranked})
    distinct_rules_included = len({_rule_group_key(f) for f in included})
    effective_detail = min(detail_max_findings, len(included))

    safe_findings = []
    for f in included:
        cf = _compact_finding(f, include_analyzed_flag=(analyzed_fps is not None))
        if analyzed_fps is not None:
            cf["already_analyzed"] = cf["fingerprint"] in analyzed_fps
        safe_findings.append(cf)

    detail_fingerprints = [f["fingerprint"] for f in safe_findings[:effective_detail]]
    sev_counts = summary_json.get("severity_counts") or {}
    has_critical = int(sev_counts.get("critical") or 0) > 0

    return {
        "scan_id": summary_json.get("scan_id"),
        "status": summary_json.get("status"),
        "security_score": summary_json.get("security_score"),
        "app_type": summary_json.get("app_type") or safe_ctx.get("primary_app_type", "library"),
        "app_context": safe_ctx,
        "severity_counts": sev_counts,
        "has_critical_findings": has_critical,
        "triage_counts": summary_json.get("triage_counts") or {},
        "coverage_warnings": safe_warnings,
        "total_findings": total_findings,
        "findings_included": len(safe_findings),
        "omitted_findings": max(0, total_findings - len(safe_findings)),
        "omitted_summary": omitted_summary,
        "distinct_rules_included": distinct_rules_included,
        "distinct_rules_total": distinct_rules_total,
        "detail_max_findings": detail_max_findings,
        "detail_fingerprints": detail_fingerprints,
        "findings": safe_findings,
        "available_lessons": _safe_lessons_list(available_lessons),
    }


def _post_openrouter_chat(
    *,
    api_key: str,
    base_url: str,
    model: str,
    messages: list[dict[str, str]],
    temperature: float,
    max_tokens: int,
    timeout_sec: int,
    use_json_mode: bool,
) -> dict[str, Any]:
    url = base_url.rstrip("/") + "/chat/completions"
    body: dict[str, Any] = {
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
    }
    if use_json_mode:
        body["response_format"] = {"type": "json_object"}

    disable_reasoning = os.getenv("OPENROUTER_DISABLE_REASONING", "").strip().lower() in {"1", "true", "yes"}
    reasoning_effort = os.getenv("OPENROUTER_REASONING_EFFORT", "").strip().lower()
    reasoning_max_raw = os.getenv("OPENROUTER_REASONING_MAX_TOKENS", "").strip()
    if disable_reasoning:
        body["reasoning"] = {"enabled": False}
    elif reasoning_max_raw.isdigit() and int(reasoning_max_raw) > 0:
        body["reasoning"] = {"max_tokens": int(reasoning_max_raw)}
    elif reasoning_effort in {"none", "minimal", "low", "medium", "high"}:
        body["reasoning"] = {"effort": reasoning_effort}

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "IronGuard-Ai/2.0",
        "X-Title": "IronGuard Ai",
    }
    site_url = os.getenv("OPENROUTER_SITE_URL", "").strip()
    if site_url:
        headers["HTTP-Referer"] = site_url

    raw = ""
    for attempt in range(2):
        req = urllib.request.Request(
            url,
            data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
            break
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:500]
            detail_low = detail.lower()
            if (
                attempt == 0
                and exc.code == 400
                and "reasoning" in body
                and any(k in detail_low for k in ("reasoning", "effort", "unknown", "unsupported"))
            ):
                body.pop("reasoning", None)
                continue
            raise _OpenRouterHTTPError(exc.code, detail) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise AIAnalysisError(f"OpenRouter network/timeout error for {model}: {exc}") from exc

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise AIAnalysisError(f"OpenRouter returned non-JSON envelope: {exc}") from exc
    if not isinstance(data, dict):
        raise AIAnalysisError("OpenRouter returned unexpected JSON envelope type.")
    if data.get("error"):
        err_obj = data["error"]
        code = 502
        if isinstance(err_obj, dict) and str(err_obj.get("code", "")).isdigit():
            code = int(err_obj["code"])
        msg = str(err_obj.get("message", err_obj))[:400] if isinstance(err_obj, dict) else str(err_obj)[:400]
        raise _OpenRouterHTTPError(code, msg)
    return data


def _extract_openrouter_content(resp_json: dict[str, Any]) -> tuple[str, str | None]:
    choices = resp_json.get("choices")
    if not isinstance(choices, list) or not choices:
        raise AIAnalysisError(f"OpenRouter returned no choices: {str(resp_json)[:300]}")
    choice = choices[0] or {}
    finish_reason = choice.get("finish_reason")
    message = choice.get("message") or {}
    content = message.get("content")
    if isinstance(content, list):
        parts = [
            str(p.get("text") or "")
            for p in content
            if isinstance(p, dict) and p.get("type", "text") == "text"
        ]
        text = "\n".join(parts).strip()
    elif isinstance(content, str):
        text = content.strip()
    else:
        text = ""
    return text, str(finish_reason) if finish_reason is not None else None


def _call_openrouter_json(
    *,
    system_prompt: str,
    user_prompt: str,
    model_cls: type[TModel],
    valid_slugs: set[str],
    max_tokens_override: int | None = None,
    timeout_override: int | None = None,
) -> tuple[dict[str, Any], str, float]:
    api_key = os.getenv("OPENROUTER_API_KEY", "").strip().strip('"').strip("'")
    primary_model = os.getenv("OPENROUTER_MODEL", "").strip().strip('"').strip("'")
    if not api_key or not primary_model:
        raise AIAnalysisConfigError("OPENROUTER_API_KEY and OPENROUTER_MODEL must be set in .env.")

    fallback_raw = os.getenv("OPENROUTER_FALLBACK_MODELS", "")
    models = [primary_model]
    for item in fallback_raw.split(","):
        cleaned = item.strip().strip('"').strip("'")
        if cleaned and cleaned not in models:
            models.append(cleaned)

    base_url = os.getenv("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1").strip()
    timeout_sec = timeout_override or _env_int("OPENROUTER_TIMEOUT_SEC", 180, min_value=15)
    max_tokens = max_tokens_override or _env_int("OPENROUTER_MAX_TOKENS", 12288, min_value=1024)
    default_json_mode = os.getenv("OPENROUTER_JSON_MODE", "true").strip().lower() not in {"0", "false", "no"}

    t0 = time.monotonic()
    last_err: Exception | None = None
    for model in models:
        json_mode = default_json_mode
        messages: list[dict[str, str]] = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]
        for attempt in range(2):
            raw_text = ""
            finish_reason: str | None = None
            try:
                resp_json = _post_openrouter_chat(
                    api_key=api_key,
                    base_url=base_url,
                    model=model,
                    messages=messages,
                    temperature=0.2,
                    max_tokens=max_tokens,
                    timeout_sec=timeout_sec,
                    use_json_mode=json_mode,
                )
                raw_text, finish_reason = _extract_openrouter_content(resp_json)
                if not raw_text:
                    if finish_reason == "length":
                        raise AIAnalysisError(
                            f"Model {model} hit max_tokens ({max_tokens}) before emitting content; increase OPENROUTER_MAX_TOKENS."
                        )
                    raise AIAnalysisError(f"Empty response content from OpenRouter model {model}.")
                validated = _validate_model_from_text(raw_text, model_cls, valid_slugs)
                return validated, model, round(time.monotonic() - t0, 1)
            except _OpenRouterHTTPError as exc:
                last_err = exc
                detail_low = exc.detail.lower()
                if (
                    exc.status_code == 400
                    and json_mode
                    and ("response_format" in detail_low or "json_object" in detail_low or "structured" in detail_low)
                ):
                    json_mode = False
                    continue
                if exc.status_code in {401, 403}:
                    raise AIAnalysisConfigError(f"OpenRouter authentication failed ({exc.status_code}): {exc.detail}") from exc
                break
            except (json.JSONDecodeError, ValidationError) as exc:
                last_err = exc
                if finish_reason == "length":
                    break
                if attempt == 0:
                    messages.append({"role": "assistant", "content": raw_text[:4000]})
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                f"Your previous response failed JSON/schema validation: {str(exc)[:1200]}\n"
                                "Return ONLY the corrected raw JSON object matching the schema. No markdown fences or extra text."
                            ),
                        }
                    )
                    continue
                break
            except AIAnalysisError as exc:
                last_err = exc
                break

    raise AIAnalysisError(f"AI analysis failed across models {models}: {last_err}")


def _call_gemini_json(
    *,
    system_prompt: str,
    user_prompt: str,
    model_cls: type[TModel],
    valid_slugs: set[str],
) -> tuple[dict[str, Any], str, float]:
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    model_name = os.getenv("GEMINI_MODEL", "").strip()
    if not api_key or not model_name:
        raise AIAnalysisConfigError("GEMINI_API_KEY and GEMINI_MODEL must be set in .env.")

    from google import genai
    from google.genai import types

    client = genai.Client(api_key=api_key)
    t0 = time.monotonic()
    last_err: Exception | None = None
    for attempt in range(2):
        try:
            response = client.models.generate_content(
                model=model_name,
                contents=user_prompt,
                config=types.GenerateContentConfig(
                    system_instruction=system_prompt,
                    response_mime_type="application/json",
                    response_schema=model_cls,
                    temperature=0.2,
                ),
            )
            raw_text = (response.text or "").strip()
            if not raw_text:
                raise AIAnalysisError("Empty response from Gemini API.")
            validated = _validate_model_from_text(raw_text, model_cls, valid_slugs)
            return validated, model_name, round(time.monotonic() - t0, 1)
        except Exception as exc:
            last_err = exc
            if attempt == 0:
                continue

    raise AIAnalysisError(f"AI analysis failed: {last_err}")



_OLLAMA_LOCK = threading.Lock()
_OPENROUTER_QUOTA_LOCK = threading.Lock()
_OPENROUTER_QUOTA_UNTIL = 0.0


def _mark_openrouter_quota_hit(err_msg: str) -> None:
    global _OPENROUTER_QUOTA_UNTIL
    err_l = (err_msg or "").lower()
    cooldown = (
        900.0
        if any(k in err_l for k in ("free-models-per-day", "daily", "insufficient_quota"))
        else 120.0
    )
    until = time.monotonic() + cooldown
    with _OPENROUTER_QUOTA_LOCK:
        if until > _OPENROUTER_QUOTA_UNTIL:
            _OPENROUTER_QUOTA_UNTIL = until


def _openrouter_in_quota_cooldown() -> bool:
    with _OPENROUTER_QUOTA_LOCK:
        return time.monotonic() < _OPENROUTER_QUOTA_UNTIL


def _should_disable_parallel_for_ollama() -> bool:
    provider = os.getenv("AI_PROVIDER", "").strip().lower()
    ollama_model = os.getenv("OLLAMA_MODEL", "").strip()
    if provider == "ollama":
        return True
    if not provider and not (
        os.getenv("OPENROUTER_API_KEY", "").strip() and os.getenv("OPENROUTER_MODEL", "").strip()
    ):
        return bool(ollama_model)
    if ollama_model and _openrouter_in_quota_cooldown():
        return True
    return False


def _call_ollama_json(
    *,
    system_prompt: str,
    user_prompt: str,
    model_cls: type[TModel],
    valid_slugs: set[str],
    max_tokens_override: int | None = None,
    timeout_override: int | None = None,
) -> tuple[dict[str, Any], str, float]:
    base_url = os.getenv("OLLAMA_BASE_URL", "http://host.docker.internal:11434").strip().rstrip("/")
    model_name = os.getenv("OLLAMA_MODEL", "").strip().strip('"').strip("'")
    if not model_name:
        raise AIAnalysisConfigError("OLLAMA_MODEL must be set in .env to use Ollama.")

    timeout_sec = timeout_override or _env_int("OLLAMA_TIMEOUT_SEC", 300, min_value=30)
    num_ctx = _env_int("OLLAMA_NUM_CTX", 12288, min_value=2048)
    num_predict = max_tokens_override or _env_int("OLLAMA_MAX_TOKENS", 6144, min_value=1024)

    messages: list[dict[str, str]] = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_prompt},
    ]
    t0 = time.monotonic()
    last_err: Exception | None = None
    for attempt in range(2):
        raw_text = ""
        try:
            body = json.dumps(
                {
                    "model": model_name,
                    "stream": False,
                    "format": "json",
                    "keep_alive": "10m",
                    "messages": messages,
                    "options": {
                        "temperature": 0.2,
                        "num_ctx": num_ctx,
                        "num_predict": num_predict,
                    },
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                f"{base_url}/api/chat",
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with _OLLAMA_LOCK:
                with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                    data = json.loads(resp.read().decode("utf-8", errors="replace"))
            raw_text = str(((data.get("message") or {}).get("content")) or "").strip()
            if not raw_text:
                raise AIAnalysisError("Empty response from Ollama API.")
            validated = _validate_model_from_text(raw_text, model_cls, valid_slugs)
            return validated, f"ollama/{model_name}", round(time.monotonic() - t0, 1)
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="ignore")[:300]
            last_err = AIAnalysisError(f"Ollama HTTP {exc.code}: {detail}")
        except Exception as exc:
            last_err = exc
        err_low = str(last_err).lower()
        if (
            attempt == 0
            and not isinstance(last_err, OSError)
            and "timed out" not in err_low
            and "ollama http" not in err_low
        ):
            if raw_text:
                messages.append({"role": "assistant", "content": raw_text[:2000]})
            messages.append(
                {
                    "role": "user",
                    "content": f"Your previous output failed JSON validation ({str(last_err)[:260]}). Return ONLY one valid JSON object matching the exact schema.",
                }
            )
    raise AIAnalysisError(f"Ollama analysis failed ({model_name}): {last_err}")


def _resolve_provider_and_language() -> tuple[str, str]:
    language = _effective_language()

    provider = os.getenv("AI_PROVIDER", "").strip().lower()
    if not provider:
        if os.getenv("OPENROUTER_API_KEY", "").strip() and os.getenv("OPENROUTER_MODEL", "").strip():
            provider = "openrouter"
        elif os.getenv("OLLAMA_MODEL", "").strip():
            provider = "ollama"
        else:
            provider = "gemini"
    if provider not in {"openrouter", "gemini", "ollama"}:
        raise AIAnalysisConfigError(f"Unsupported AI_PROVIDER='{provider}'. Use 'openrouter', 'gemini', or 'ollama'.")
    return provider, language


def _dispatch_llm(
    *,
    provider: str,
    language: str,
    model_cls: type[TModel],
    task_hint: str,
    user_prompt: str,
    valid_slugs: set[str],
    max_tokens_override: int | None = None,
    timeout_override: int | None = None,
) -> tuple[dict[str, Any], str, float]:
    include_schema = provider in {"openrouter", "ollama"}
    system_prompt = _build_system_prompt(language, model_cls, include_schema=include_schema, task_hint=task_hint)
    if provider == "ollama":
        return _call_ollama_json(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            model_cls=model_cls,
            valid_slugs=valid_slugs,
            max_tokens_override=max_tokens_override,
            timeout_override=None,
        )
    if provider == "openrouter":
        if os.getenv("OLLAMA_MODEL", "").strip() and _openrouter_in_quota_cooldown():
            return _call_ollama_json(
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                model_cls=model_cls,
                valid_slugs=valid_slugs,
                max_tokens_override=max_tokens_override,
                timeout_override=None,
            )
        try:
            return _call_openrouter_json(
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                model_cls=model_cls,
                valid_slugs=valid_slugs,
                max_tokens_override=max_tokens_override,
                timeout_override=timeout_override,
            )
        except AIAnalysisError as exc:
            fb_mode = os.getenv("AI_FALLBACK_PROVIDER", "auto").strip().lower()
            ollama_model = os.getenv("OLLAMA_MODEL", "").strip()
            err_l = str(exc).lower()
            is_quota = any(k in err_l for k in ("429", "rate limit", "quota", "free-models-per-day", "insufficient_quota"))
            if ollama_model and (fb_mode == "ollama" or (fb_mode == "auto" and is_quota)):
                if is_quota:
                    _mark_openrouter_quota_hit(err_l)
                try:
                    return _call_ollama_json(
                        system_prompt=system_prompt,
                        user_prompt=user_prompt,
                        model_cls=model_cls,
                        valid_slugs=valid_slugs,
                        max_tokens_override=max_tokens_override,
                        timeout_override=None,
                    )
                except Exception as o_exc:
                    raise AIAnalysisError(f"{exc} | Ollama fallback failed: {o_exc}") from o_exc
            raise
    return _call_gemini_json(
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        model_cls=model_cls,
        valid_slugs=valid_slugs,
    )


def _resolve_effective_provider(default_provider: str, model_used: str | None) -> str:
    m = (model_used or "").strip().lower()
    if m.startswith("ollama/") or m.startswith("ollama:"):
        return "ollama"
    if m.startswith("gemini/") or m.startswith("models/gemini"):
        return "gemini"
    if m.startswith("openrouter/"):
        return "openrouter"
    return default_provider


def _has_arabic_chars(text: str) -> bool:
    return bool(re.search(r"[\u0600-\u06FF]", text or ""))


def _is_dast_only_scan(summary_json: dict[str, Any]) -> bool:
    warns = summary_json.get("coverage_warnings") or []
    for w in warns:
        if isinstance(w, dict) and str(w.get("type") or "") == "dast_only_no_source":
            return True
    tools = [str(t).lower() for t in (summary_json.get("tools_executed") or [])]
    sast_tools = {"semgrep", "bandit", "npm_audit", "pip_audit", "trivy", "osv_scanner", "gitleaks", "mobsf"}
    dast_tools = {"katana", "nuclei", "zap"}
    return bool(tools) and any(t in dast_tools for t in tools) and not any(t in sast_tools for t in tools)


def _severity_breakdown_text(summary_json: dict[str, Any], *, language: str) -> tuple[int, str]:
    sev = summary_json.get("severity_counts") or {}
    counts = {
        k: int(sev.get(k) or 0)
        for k in ("critical", "high", "medium", "low", "info")
    }
    total = int(summary_json.get("total_findings") or sum(counts.values()))
    labels = (
        [("critical", "حرجة"), ("high", "عالية"), ("medium", "متوسطة"), ("low", "منخفضة"), ("info", "معلوماتية")]
        if language == "ar"
        else [("critical", "critical"), ("high", "high"), ("medium", "medium"), ("low", "low"), ("info", "info")]
    )
    parts = [f"{counts[k]} {lbl}" for k, lbl in labels if counts[k] > 0]
    sep = "، و" if language == "ar" else ", and "
    comma = "، " if language == "ar" else ", "
    if not parts:
        txt = "لا توجد نتائج مصنّفة" if language == "ar" else "no categorized findings"
    elif len(parts) == 1:
        txt = parts[0]
    else:
        txt = comma.join(parts[:-1]) + sep + parts[-1]
    return total, txt


def _build_deterministic_executive_summary(
    summary_json: dict[str, Any],
    payload: dict[str, Any],
    *,
    language: str,
) -> str:
    total, breakdown = _severity_breakdown_text(summary_json, language=language)
    if payload.get("total_findings") is not None:
        total = int(payload["total_findings"])
    tools = [str(t) for t in (summary_json.get("tools_executed") or []) if t]
    tools_str = ", ".join(tools) if tools else ("أدوات الفحص" if language == "ar" else "configured scanners")
    dast_only = _is_dast_only_scan(summary_json)

    findings = [f for f in (summary_json.get("findings") or []) if isinstance(f, dict)]
    top_names: list[str] = []
    for sev_target in ("critical", "high", "medium"):
        for f in findings:
            if str(f.get("adjusted_severity") or "").lower() != sev_target:
                continue
            rid = str(f.get("rule_id") or "").strip()
            title = str(f.get("title") or "").strip()
            label = f"{title} ({rid})" if title and rid and rid not in title else (title or rid)
            if label and label not in top_names:
                top_names.append(label[:70])
            if len(top_names) >= 3:
                break
        if len(top_names) >= 3:
            break

    if language == "ar":
        scope = "فحص ديناميكي (DAST) فقط" if dast_only else "فحص أمني"
        base = (
            f"اكتمل {scope} للتطبيق عبر الأدوات ({tools_str})، وأسفر عن {total} نتيجة موزّعة كالتالي: "
            f"{breakdown}."
        )
        if top_names:
            base += f" من أبرز القواعد المرصودة: {'؛ '.join(top_names)}."
        return base + " يُنصح بالبدء بمعالجة النتائج الأعلى خطورة ثم تقوية الإعدادات والترويسات الأمنية."

    scope = "dynamic (DAST-only) scan" if dast_only else "security scan"
    base = (
        f"Completed a {scope} using ({tools_str}), identifying {total} finding(s): {breakdown}."
    )
    if top_names:
        base += f" Key observed rules include: {'; '.join(top_names)}."
    return base + " Prioritize fixing the highest-severity findings first, then harden headers and configuration."


def _build_deterministic_strategy(summary_json: dict[str, Any], *, language: str) -> str:
    findings = [f for f in (summary_json.get("findings") or []) if isinstance(f, dict)]
    blob = " ".join(
        f"{f.get('rule_id', '')} {f.get('title', '')} {' '.join(f.get('cwe_list') or [])} {f.get('source_tool', '')}"
        for f in findings
    ).lower()
    steps: list[str] = []
    if any(k in blob for k in ("cwe-89", "zap-40018", "sql injection")):
        steps.append(
            "إغلاق ثغرات حقن SQL باستخدام الاستعلامات المُعامَلة (Parameterized Queries / ORM) والتحقق الصارم من المدخلات مع تقييد WAF مؤقتاً."
            if language == "ar"
            else "Fix SQL Injection using parameterized queries / ORM and strict input validation, paired with temporary WAF filtering."
        )
    if any(k in blob for k in ("cwe-1395", "zap-10003", "vulnerable js")):
        steps.append(
            "تحديث مكتبات JavaScript الأمامية المصابة إلى إصدارات مدعومة وآمنة واختبار التوافق."
            if language == "ar"
            else "Upgrade vulnerable front-end JavaScript libraries to supported patched releases and verify compatibility."
        )
    if any(k in blob for k in ("prometheus", "/metrics", "swagger", "openapi")):
        steps.append(
            "تقييد الوصول إلى نقاط المراقبة والتوثيق (/metrics و/api-docs) على الشبكة الداخلية أو خلف مصادقة وصلاحيات."
            if language == "ar"
            else "Restrict monitoring and API documentation endpoints (/metrics, /api-docs) to internal networks or behind authentication."
        )
    if any(k in blob for k in ("csp", "cors", "header", "zap-10038", "zap-10055", "zap-10098")):
        steps.append(
            "تفعيل ترويسات الأمان الأساسية (CSP، X-Content-Type-Options، Referrer-Policy، COOP/CORP)، وضبط CORS على نطاقات صريحة موثوقة فقط (دون 'self')، واختبار COEP بوضع Report-Only قبل الإلزام."
            if language == "ar"
            else "Deploy baseline security headers (CSP, X-Content-Type-Options, Referrer-Policy, COOP/CORP), restrict CORS to explicit trusted origins (never 'self'), and roll out COEP in Report-Only mode first."
        )
    if any(k in blob for k in ("npm_audit", "pip_audit", "trivy", "osv_scanner")):
        steps.append(
            "مراجعة وترقية التبعيات المتأثرة على فرع Git منفصل مع تجنب الترقيات الكاسرة القسرية (--force)."
            if language == "ar"
            else "Review and upgrade affected dependencies on a separate Git branch while avoiding forced breaking upgrades (--force)."
        )
    if not steps:
        steps.append(
            "تطبيق مبدأ أقل صلاحية ومراجعة إعدادات الخادم والوسيط العكسي ثم إعادة الفحص بعد كل إصلاح."
            if language == "ar"
            else "Apply least privilege, harden reverse-proxy/application settings, and re-scan after each fix."
        )
    return " ".join(f"{i+1}) {s}" for i, s in enumerate(steps))


def _apply_summary_guardrails(
    report: dict[str, Any],
    summary_json: dict[str, Any],
    payload: dict[str, Any],
    *,
    language: str,
    provider_used: str,
) -> None:
    exec_txt = str(report.get("executive_summary_ar") or "")
    strat_txt = str(report.get("overall_protection_strategy_ar") or "")
    is_ollama = provider_used == "ollama"
    dast_only = _is_dast_only_scan(summary_json)

    replace_exec = is_ollama or not exec_txt.strip()
    if language == "en" and _has_arabic_chars(exec_txt):
        replace_exec = True
    elif dast_only and re.search(r"تحليلي\s*\(\s*SAST\s*\)\s*فقط|SAST[- ]only|only\s+static", exec_txt, re.I):
        replace_exec = True
    elif language == "ar" and any(b in exec_txt for b in ("عوامل عامة", "تغيرة", "درجات حرارة", "العالية السرامة", "triage", "تriage")):
        replace_exec = True
    if replace_exec:
        report["executive_summary_ar"] = _build_deterministic_executive_summary(summary_json, payload, language=language)

    replace_strat = not strat_txt.strip()
    if language == "en" and _has_arabic_chars(strat_txt):
        replace_strat = True
    elif is_ollama:
        replace_strat = True
    elif dast_only and re.search(r"\bGit\b|سلسلة التوريد|supply chain|SAST[- ]only", strat_txt, re.I):
        replace_strat = True
    elif re.search(r"CSP.{0,35}(?:لمنع|تحمي|prevent|mitigate).{0,25}SQL", strat_txt, re.I):
        replace_strat = True
    if replace_strat:
        report["overall_protection_strategy_ar"] = _build_deterministic_strategy(summary_json, language=language)


def analyze_scan_summary(
    summary_json: dict[str, Any],
    available_lessons: list[dict[str, Any]],
) -> dict[str, Any]:
    provider, language = _resolve_provider_and_language()
    max_findings = _env_int("AI_MAX_FINDINGS", 40, min_value=1)
    detail_max = min(_env_int("AI_DETAIL_MAX_FINDINGS", 20, min_value=1), max_findings)

    payload = build_redacted_ai_payload(
        summary_json,
        available_lessons,
        max_findings=max_findings,
        detail_max_findings=detail_max,
    )
    valid_slugs = {str(lesson["slug"]) for lesson in available_lessons}

    task_hint = (
        f"اعتمد على جميع النتائج المرفقة ({payload['findings_included']}/{payload['total_findings']}) لكتابة الملخص والاستراتيجية، وأنشئ بطاقات تفصيلية داخل top_findings لأهم النتائج الموجودة في detail_fingerprints فقط (بحد أقصى {detail_max} بطاقة)."
        if language == "ar"
        else f"Base executive_summary_ar and overall_protection_strategy_ar on all included findings ({payload['findings_included']}/{payload['total_findings']}), and generate detailed top_findings cards only for the fingerprints listed in detail_fingerprints (max {detail_max} cards)."
    )
    lead = (
        "حلّل نتائج الفحص الأمني المنقّحة التالية، وولّد تقريراً عربياً مع طبقة حماية لكل ثغرة مطلوبة:\n"
        if language == "ar"
        else "Analyze the following redacted scan summary and generate the JSON security report with protection layers:\n"
    )
    report, model_used, elapsed = _dispatch_llm(
        provider=provider,
        language=language,
        model_cls=ArabicScanReport,
        task_hint=task_hint,
        user_prompt=lead + json.dumps(payload, ensure_ascii=False),
        valid_slugs=valid_slugs,
    )
    _eff_provider = _resolve_effective_provider(provider, model_used)
    _apply_summary_guardrails(report, summary_json, payload, language=language, provider_used=_eff_provider)
    report["analysis_meta"] = {
        "language": language,
        "provider": _eff_provider,
        "model": model_used,
        "elapsed_sec": elapsed,
        "total_findings": payload["total_findings"],
        "findings_included": payload["findings_included"],
        "omitted_findings": payload["omitted_findings"],
        "omitted_summary": payload["omitted_summary"],
        "distinct_rules_included": payload["distinct_rules_included"],
        "distinct_rules_total": payload["distinct_rules_total"],
        "detail_max_findings": detail_max,
        "streamed": False,
    }
    return report


def analyze_findings_batch(
    app_context: dict[str, Any],
    findings_rows: list[dict[str, Any]],
    available_lessons: list[dict[str, Any]],
    *,
    app_type: str = "library",
) -> dict[str, Any]:
    provider, language = _resolve_provider_and_language()
    safe_ctx = sanitize_context_for_ai(app_context, SAFE_CONTEXT_KEYS)
    compact = [_compact_finding(f) for f in findings_rows]
    requested_fps = {f["fingerprint"] for f in compact if f["fingerprint"]}
    payload = {
        "app_type": app_type or safe_ctx.get("primary_app_type", "library"),
        "app_context": safe_ctx,
        "findings": compact,
        "available_lessons": _safe_lessons_list(available_lessons),
    }
    valid_slugs = {str(lesson["slug"]) for lesson in available_lessons}

    task_hint = (
        "المهمة: أنتج بطاقة تحليل وطبقة حماية لكل ثغرة داخل المصفوفة findings المرفقة فقط دون توليد ملخص تنفيذي أو تغيير قيم fingerprint."
        if language == "ar"
        else "Task: Generate one FindingAnalysis card with protection_layer for each finding in the provided findings array only. Keep fingerprint values exact and do not emit executive summary fields."
    )
    lead = (
        "حلّل دفعة الثغرات المنقّحة التالية:\n"
        if language == "ar"
        else "Analyze the following micro-batch of redacted findings:\n"
    )
    result, model_used, elapsed = _dispatch_llm(
        provider=provider,
        language=language,
        model_cls=FindingBatchReport,
        task_hint=task_hint,
        user_prompt=lead + json.dumps(payload, ensure_ascii=False),
        valid_slugs=valid_slugs,
        max_tokens_override=min(_env_int("OPENROUTER_MAX_TOKENS", 12288, min_value=1024), 4096),
        timeout_override=min(_env_int("OPENROUTER_TIMEOUT_SEC", 180, min_value=15), 120),
    )
    deduped: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in result.get("findings") or []:
        fp = str(item.get("fingerprint") or "")
        if fp in requested_fps and fp not in seen:
            seen.add(fp)
            deduped.append(item)
    return {
        "findings": deduped,
        "meta": {
            "language": language,
            "provider": _resolve_effective_provider(provider, model_used),
            "model": model_used,
            "elapsed_sec": elapsed,
        },
    }


def analyze_scan_summary_only(
    summary_json: dict[str, Any],
    finding_rows: list[dict[str, Any]],
    available_lessons: list[dict[str, Any]],
) -> dict[str, Any]:
    provider, language = _resolve_provider_and_language()
    max_findings = _env_int("AI_MAX_FINDINGS", 40, min_value=1)
    detail_max = min(_env_int("AI_DETAIL_MAX_FINDINGS", 20, min_value=1), max_findings)

    analyzed_fps = {
        str(r.get("fingerprint") or "")
        for r in finding_rows
        if r.get("already_analyzed") or r.get("ai_explanation_json")
    }
    payload = build_redacted_ai_payload(
        summary_json,
        available_lessons,
        max_findings=max_findings,
        detail_max_findings=detail_max,
        analyzed_fps=analyzed_fps,
    )
    valid_slugs = {str(lesson["slug"]) for lesson in available_lessons}

    task_hint = (
        "المهمة: بطاقات الثغرات التفصيلية حُلّلت مسبقاً في قاعدة البيانات. ولّد فقط executive_summary_ar وcoverage_notice_ar وoverall_protection_strategy_ar وpriority_order وconfidence بناءً على جميع النتائج المرفقة والأعداد."
        if language == "ar"
        else "Task: Individual finding cards were already analyzed and saved. Generate ONLY executive_summary_ar, coverage_notice_ar, overall_protection_strategy_ar, priority_order, and confidence based on all included findings and counts."
    )
    lead = (
        "أصدر الملخص التنفيذي والاستراتيجية النهائية للتقرير التالي:\n"
        if language == "ar"
        else "Produce the final executive summary and overall protection strategy for this redacted scan:\n"
    )
    report, model_used, elapsed = _dispatch_llm(
        provider=provider,
        language=language,
        model_cls=SummaryOnlyReport,
        task_hint=task_hint,
        user_prompt=lead + json.dumps(payload, ensure_ascii=False),
        valid_slugs=valid_slugs,
        max_tokens_override=min(_env_int("OPENROUTER_MAX_TOKENS", 12288, min_value=1024), 4096),
        timeout_override=min(_env_int("OPENROUTER_TIMEOUT_SEC", 180, min_value=15), 120),
    )
    _eff_provider = _resolve_effective_provider(provider, model_used)
    _apply_summary_guardrails(report, summary_json, payload, language=language, provider_used=_eff_provider)
    report["top_findings"] = []
    report["analysis_meta"] = {
        "language": language,
        "provider": _eff_provider,
        "model": model_used,
        "elapsed_sec": elapsed,
        "total_findings": payload["total_findings"],
        "findings_included": payload["findings_included"],
        "omitted_findings": payload["omitted_findings"],
        "omitted_summary": payload["omitted_summary"],
        "distinct_rules_included": payload["distinct_rules_included"],
        "distinct_rules_total": payload["distinct_rules_total"],
        "detail_max_findings": detail_max,
        "streamed": True,
    }
    return report


def _call_in_lang(lang: str, fn):
    tok = _LANGUAGE_OVERRIDE.set(lang)
    try:
        return fn()
    finally:
        _LANGUAGE_OVERRIDE.reset(tok)


def run_with_languages(fn, *, lang: str | None = None) -> tuple[dict[str, Any], dict[str, str]]:
    target_langs = _resolve_target_languages(lang)
    parallel = (
        len(target_langs) > 1
        and os.getenv("AI_BILINGUAL_PARALLEL", "true").strip().lower() in {"1", "true", "yes", "on"}
    )
    results: dict[str, Any] = {}
    errors: dict[str, str] = {}
    if parallel:
        with ThreadPoolExecutor(max_workers=len(target_langs)) as pool:
            futs = {pool.submit(_call_in_lang, lg, fn): lg for lg in target_langs}
            for fut in as_completed(futs):
                lg = futs[fut]
                try:
                    results[lg] = fut.result()
                except Exception as exc:
                    errors[lg] = str(exc)
        if results and errors:
            for lg in list(errors.keys()):
                try:
                    time.sleep(2.0)
                    results[lg] = _call_in_lang(lg, fn)
                    del errors[lg]
                except Exception as exc:
                    errors[lg] = str(exc)
    else:
        for lg in target_langs:
            try:
                results[lg] = _call_in_lang(lg, fn)
            except Exception as exc:
                errors[lg] = str(exc)
    return results, errors


def analyze_scan_summary_bilingual(
    summary_json: dict[str, Any],
    available_lessons: list[dict[str, Any]],
    *,
    lang: str | None = None,
) -> dict[str, Any]:
    target_langs = _resolve_target_languages(lang)
    results, errors = run_with_languages(
        lambda: analyze_scan_summary(summary_json, available_lessons),
        lang=lang,
    )
    if not results:
        first_err = next(iter(errors.values()), "Unknown AI error")
        if "must be set" in first_err or "authentication failed" in first_err.lower():
            raise AIAnalysisConfigError(first_err)
        raise AIAnalysisError(first_err)
    ws = resolve_uses_websockets(
        summary_json.get("app_context"),
        summary_json.get("coverage_warnings"),
    )
    for lg, rep in list(results.items()):
        if isinstance(rep, dict):
            results[lg] = sanitize_ai_report(
                rep,
                language=lg,
                uses_websockets=ws,
                scan_status=summary_json.get("status"),
                coverage_warnings=summary_json.get("coverage_warnings"),
            )
    return merge_bilingual_report(
        results.get("ar"),
        results.get("en"),
        primary_lang=target_langs[0],
        missing_languages=list(errors.keys()) or None,
    )
