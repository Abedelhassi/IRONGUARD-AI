from __future__ import annotations

import hashlib
import re
from typing import Any

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
SEVERITY_PENALTY = {"critical": 25.0, "high": 10.0, "medium": 4.0, "low": 1.0, "info": 0.0}
ACTIVE_TRIAGE = {
    "action_required",
    "action_required_infra",
    "secret_review_required",
    "high_priority_review",
    "code_review",
}
SCA_TOOLS = {"npm_audit", "pip_audit", "trivy", "osv_scanner"}

SENSITIVE_META_KEYS = {
    "lines", "matched_line", "code", "snippet", "raw", "raw_request",
    "raw_response", "response_body", "request_body", "authorization",
    "cookie", "set-cookie", "password", "secret", "token", "api_key", "apikey",
}

CWE_PATTERN = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)

HIGH_PRIORITY_CWES = {
    "CWE-89", "CWE-78", "CWE-77", "CWE-94", "CWE-79", "CWE-22", "CWE-23",
    "CWE-502", "CWE-918", "CWE-639", "CWE-287", "CWE-306", "CWE-862",
    "CWE-863", "CWE-611", "CWE-434", "CWE-295", "CWE-119", "CWE-120",
    "CWE-416", "CWE-787", "CWE-290", "CWE-444",
}

SECRET_CWES = {"CWE-798", "CWE-259", "CWE-321"}

CLIENT_HARDENING_CWES = {"CWE-312", "CWE-319", "CWE-922", "CWE-276", "CWE-732"}

CRYPTO_CWES = {"CWE-327", "CWE-328", "CWE-330"}

_HELPER_DIRS = {
    "scripts", "tools", "tests", "test", "__tests__",
    "docs", "examples", "fixtures", "benchmarks",
}
_HELPER_NAME_RE = re.compile(
    r"^(?:(?:export|scan|rank)_.*\.(?:cjs|js|mjs|ts|tsx|jsx|py)|.*\.(?:test|spec)\.(?:cjs|js|mjs|ts|tsx|jsx|py))$",
    re.IGNORECASE,
)



_EXTRA_HELPER_FILE_RE = re.compile(
    r"(?:^|/)(?:"
    r"(?:scripts?|tools?|tests?|__tests__|spec|examples?|docs?|demo|fixtures?|mocks?)/|"
    r"export_full_code[^/]*\.(?:c?js|mjs|ts|py|ps1)$|"
    r"scan_[a-z0-9_-]+\.(?:c?js|mjs|ps1|sh)$|"
    r"rank_[a-z0-9_-]+\.(?:c?js|mjs|js|py)$|"
    r"(?:dump|debug)_[a-z0-9_-]+\.(?:c?js|mjs|js|py|ps1)$|"
    r"[^/]+\.(?:test|spec)\.(?:c?js|mjs|jsx?|tsx?|py)$"
    r")",
    re.IGNORECASE,
)
def _is_helper_script_ext(location: str) -> bool:
    norm = str(location or "").replace("\\", "/").split(":", 1)[0]
    if not norm:
        return False
    return bool(_EXTRA_HELPER_FILE_RE.search(norm))

def is_helper_script_path(location: str) -> bool:
    file_part = str(location or "").split("#", 1)[0].split(":", 1)[0].replace("\\", "/").lstrip("./")
    if not file_part:
        return _is_helper_script_ext(location)
    parts = [p.lower() for p in file_part.split("/") if p]
    if any(seg in _HELPER_DIRS for seg in parts[:-1]):
        return True
    if parts and _HELPER_NAME_RE.match(parts[-1]):
        return True
    return False


def normalize_severity(sev: str | None) -> str:
    s = (sev or "info").strip().lower()
    mapping = {
        "error": "high",
        "warning": "medium",
        "moderate": "medium",
        "critical": "critical",
        "high": "high",
        "medium": "medium",
        "low": "low",
        "info": "info",
        "informational": "info",
    }
    return mapping.get(s, "info")


def normalize_cwes(raw: Any) -> list[str]:
    if not raw:
        return []
    items = raw if isinstance(raw, list) else [raw]
    found: set[str] = set()
    for item in items:
        for match in CWE_PATTERN.findall(str(item)):
            found.add(match.upper())
    return sorted(found)


def make_fingerprint(
    source_tool: str,
    rule_id: str,
    location: str,
    matcher: str | None = None,
) -> str:
    m = str(matcher or "").strip().lower()
    raw_str = f"{source_tool}|{rule_id}|{m}|{location}" if m else f"{source_tool}|{rule_id}|{location}"
    raw = raw_str.encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:24]


def redact_metadata(meta: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(meta, dict):
        return {}
    clean: dict[str, Any] = {}
    for k, v in meta.items():
        if k.lower() in SENSITIVE_META_KEYS:
            continue
        if isinstance(v, dict):
            clean[k] = redact_metadata(v)
        elif isinstance(v, list):
            clean[k] = [redact_metadata(i) if isinstance(i, dict) else i for i in v[:20]]
        elif isinstance(v, str) and len(v) > 500:
            clean[k] = v[:500] + "..."
        else:
            clean[k] = v
    return clean


def apply_triage_rules(
    finding: dict[str, Any],
    *,
    target_is_local_http: bool = False,
) -> dict[str, Any]:
    source_tool = str(finding.get("source_tool", "")).lower()
    rule_id = str(finding.get("rule_id", ""))
    rule_lower = rule_id.lower()
    meta = redact_metadata(finding.get("metadata_json") or finding.get("metadata"))
    cwes = normalize_cwes(finding.get("cwe_list"))
    orig_sev = normalize_severity(finding.get("original_severity"))
    adj_sev = normalize_severity(finding.get("adjusted_severity") or orig_sev)

    status_code = meta.get("http_status")
    extracted = " ".join(str(x) for x in meta.get("extracted_results", [])).lower()
    matcher = str(meta.get("matcher", "")).lower()
    cwe_set = set(cwes)

    if rule_lower == "waf-detect" and status_code == 200:
        triage = "likely_false_positive"
    elif rule_lower == "ssh-auth-methods" and ("password" in extracted or "keyboard-interactive" in extracted):
        adj_sev = "medium"
        triage = "action_required_infra"
    elif target_is_local_http and (
        (rule_lower == "http-missing-security-headers" and matcher == "strict-transport-security")
        or (source_tool == "zap" and (rule_lower == "zap-10035" or "strict-transport-security" in str(finding.get("title") or "").lower()))
    ):
        triage = "expected_on_local_http"
    elif target_is_local_http and source_tool == "zap" and rule_lower == "zap-10106":
        triage = "expected_on_local_http"
    elif source_tool == "gitleaks" or (cwe_set & SECRET_CWES) or "secret" in rule_lower or "bcrypt-hash" in rule_lower:
        triage = "secret_review_required"
        if adj_sev in ("low", "info"):
            adj_sev = "high"
    elif cwe_set & HIGH_PRIORITY_CWES:
        triage = "high_priority_review"
    elif source_tool in SCA_TOOLS:
        triage = "action_required" if adj_sev in ("critical", "high", "medium") else "dependency_review"
    elif (cwe_set & CLIENT_HARDENING_CWES) or (cwe_set & CRYPTO_CWES):
        triage = "action_required"
    elif any(
        k in rule_lower
        for k in (
            "path-traversal", "sqli", "sql-injection", "command-injection",
            "xss", "ssrf", "jwt", "eval", "dangerouslysetinnerhtml",
            "nodeintegration", "contextisolation", "localstorage",
            "deserialization", "pickle", "request-host-used",
        )
    ):
        triage = "high_priority_review"
    else:
        triage = str(finding.get("triage_status") or "code_review")

    # [FIX6] downgrade misleading high_priority_review
    _loc_raw = str(finding.get("location", ""))
    _is_helper_flag = bool(meta.get("is_helper_script")) or is_helper_script_path(_loc_raw)
    if _is_helper_flag:
        meta["is_helper_script"] = True
    if triage == "high_priority_review":
        _test_name_low = str(meta.get("test_name") or "").lower()
        if (
            source_tool == "bandit"
            and (rule_lower == "b606" or "start_process_with_no_shell" in _test_name_low)
            and adj_sev in ("low", "info")
        ):
            triage = "code_review"
        elif _is_helper_flag and adj_sev != "critical":
            triage = "code_review"

    location = str(finding.get("location", ""))[:300]
    title = str(finding.get("title") or rule_id)[:250]
    _matcher_lbl = str(meta.get("matcher") or "").strip()
    if rule_lower == "http-missing-security-headers" and _matcher_lbl and _matcher_lbl.lower() not in title.lower():
        title = f"{title}: {_matcher_lbl}"[:250]
    if is_helper_script_path(location):
        meta["is_helper_script"] = True

    # fix6: downgrade B606 (low/info, no shell) and non-secret helper scripts
    _is_secret_item = (
        triage == "secret_review_required"
        or source_tool == "gitleaks"
        or "secret" in rule_lower
        or "bcrypt-hash" in rule_lower
        or bool(cwe_set & {"CWE-798", "CWE-259", "CWE-321"})
    )
    if triage == "high_priority_review" and not _is_secret_item:
        _meta_blob = str(meta).lower()
        _has_shell = "shell=true" in _meta_blob or "'shell': true" in _meta_blob or '"shell": true' in _meta_blob
        if ("b606" in rule_lower) and adj_sev in ("low", "info") and not _has_shell:
            triage = "code_review"
        elif is_helper_script_path(location):
            triage = "code_review"

    return {
        "fingerprint": make_fingerprint(
            source_tool,
            rule_id,
            location,
            matcher=str(meta.get("matcher") or "") if (source_tool in ("nuclei", "zap") or rule_lower == "http-missing-security-headers") else "",
        ),
        "source_tool": source_tool,
        "category": str(finding.get("category") or "sast"),
        "language": finding.get("language"),
        "rule_id": rule_id,
        "title": title,
        "location": location,
        "original_severity": orig_sev,
        "adjusted_severity": adj_sev,
        "triage_status": triage,
        "cwe_list": cwes,
        "metadata_json": meta,
    }


def match_lesson_slug(finding: dict[str, Any], lessons: list[dict[str, Any]]) -> str | None:
    keys = {c.upper() for c in finding.get("cwe_list", [])}
    rule_lower = str(finding.get("rule_id", "")).lower()
    tool_lower = str(finding.get("source_tool", "")).lower()
    for lesson in lessons:
        match_keys = lesson.get("match_keys") or []
        for mk in match_keys:
            mk_str = str(mk)
            if mk_str.upper() in keys:
                return lesson["slug"]
            if mk_str.lower() == tool_lower or mk_str.lower() in rule_lower:
                return lesson["slug"]
    return None


_INFO_WARNING_TYPES = {"dast_only_no_source"}


def is_blocking_coverage_warning(warning: Any) -> bool:
    if not isinstance(warning, dict):
        return bool(warning)
    if warning.get("informational") is True:
        return False
    return str(warning.get("type") or "").strip().lower() not in _INFO_WARNING_TYPES


def compute_security_score(
    findings: list[dict[str, Any]],
    scan_status: str,
    coverage_warnings: list[dict[str, Any]],
) -> int | None:
    if scan_status in ("target_unreachable", "failed"):
        return None

    direct_penalty = 0.0
    sca_penalty = 0.0
    code_review_penalty = 0.0
    helper_penalty = 0.0

    for f in findings:
        triage = str(f.get("triage_status") or "")
        if triage not in ACTIVE_TRIAGE:
            continue
        sev = str(f.get("adjusted_severity") or "info").lower()
        base = SEVERITY_PENALTY.get(sev, 0.0)
        if base <= 0:
            continue
        meta = f.get("metadata_json") if isinstance(f.get("metadata_json"), dict) else (
            f.get("metadata") if isinstance(f.get("metadata"), dict) else {}
        )
        is_helper = bool(meta.get("is_helper_script")) or is_helper_script_path(str(f.get("location") or ""))
        tool = str(f.get("source_tool") or "").lower()

        if sev == "critical" or triage == "secret_review_required":
            direct_penalty += base
        elif is_helper:
            helper_penalty += base * 0.2
        elif tool in SCA_TOOLS:
            sca_penalty += base * (0.5 if triage == "code_review" else 1.0)
        elif triage == "code_review":
            code_review_penalty += base * 0.5
        else:
            direct_penalty += base

    total_penalty = (
        direct_penalty
        + min(25.0, sca_penalty)
        + min(15.0, code_review_penalty)
        + min(10.0, helper_penalty)
    )
    has_blocking = any(is_blocking_coverage_warning(w) for w in (coverage_warnings or []))
    cap = 89 if (scan_status == "incomplete" or has_blocking) else 100
    has_dast_critical = any(
        str(f.get("source_tool") or "").lower() in ("zap", "nuclei")
        and str(f.get("triage_status") or "") in ACTIVE_TRIAGE
        and str(f.get("adjusted_severity") or "").lower() == "critical"
        for f in findings
    )
    has_dast_high_priority = any(
        str(f.get("source_tool") or "").lower() in ("zap", "nuclei")
        and str(f.get("triage_status") or "") == "high_priority_review"
        and str(f.get("adjusted_severity") or "").lower() == "high"
        for f in findings
    )
    if has_dast_critical:
        cap = min(cap, 49)
    elif has_dast_high_priority:
        cap = min(cap, 69)
    return int(round(max(0.0, min(float(cap), 100.0 - total_penalty))))
