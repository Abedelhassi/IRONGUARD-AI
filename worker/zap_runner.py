from __future__ import annotations

import json
import os
import re
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

import httpx

try:
    import yaml  # type: ignore
except Exception:
    yaml = None

_OPENAPI_PATH_RE = re.compile(
    r"(?:/(?:swagger|openapi)(?:[-_.][a-z0-9]+)*\.(?:ya?ml|json)|/api-docs(?:/(?:swagger|openapi)\.(?:ya?ml|json))?|/v[23]/api-docs)$",
    re.IGNORECASE,
)
_COMMON_SPEC_PATHS = (
    "/openapi.json",
    "/openapi.yaml",
    "/swagger.json",
    "/swagger.yaml",
    "/api-docs/swagger.json",
    "/api-docs/swagger.yaml",
    "/v3/api-docs",
)
_SENSITIVE_EXCLUDE_REGEX = (
    r".*(?:^|/)(?:logout|log-out|signout|sign-out|sign_out|reset|destroy|drop|truncate|student-sync)(?:/|\?|$).*"
)
_STATIC_EXCLUDE_REGEX = (
    r".*\.(?:css|png|jpe?g|gif|svg|ico|avif|webp|bmp|tiff?|woff2?|ttf|eot|otf|map|mp4|webm|mp3|wav|ogg|wasm|pdf|zip)(?:\?.*)?$"
)
_NOISE_EXCLUDE_REGEXES = (
    r".*/socket\.io(?:/|\?|$).*",
    # Anchor after host:port/ so http://host:3002 is never excluded
    r"^https?://[^/]+/.*\.[a-zA-Z0-9]{1,8}:\d+(?::\d+)?(?:\?.*)?$",
    r".*/node_modules(?:/|\?|$).*",
)
# Exclude static bundles/assets from Active Scan ONLY so passive scan still catches zap-10003 (Vulnerable JS Library)
_ASCAN_EXTRA_EXCLUDE_REGEXES = (
    r".*\.(?:js|mjs|cjs|css|md)(?:\?.*)?$",
    r".*/assets/i18n/.*",
    r".*/assets/public/.*",
)

_NOISE_URL_RE = re.compile(
    r"(?:/socket\.io(?:/|\?|$)|^https?://[^/]+/.*\.[a-zA-Z0-9]{1,8}:\d+(?::\d+)?(?:\?.*)?$|/node_modules(?:/|\?|$))",
    re.IGNORECASE,
)
_SECRET_SNIPPET_RE = re.compile(
    r"(?i)(authorization\s*:[^\r\n]*|cookie\s*:[^\r\n]*|set-cookie\s*:[^\r\n]*|bearer\s+[A-Za-z0-9._\-]+|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]*)"
)

# Site-wide passive/header/informational rules folded to 1 finding per rule per origin
_FOLD_RULE_IDS = {
    "zap-10098",  # Cross-Domain Misconfiguration
    "zap-10038",  # CSP Header Not Set
    "zap-10055",  # CSP: Failure to Define Directive with No Fallback
    "zap-10020",  # Missing Anti-clickjacking Header
    "zap-10021",  # X-Content-Type-Options Header Missing
    "zap-10035",  # Strict-Transport-Security Header Not Set
    "zap-10036",  # Server Leaks Version Information
    "zap-10037",  # Server Leaks X-Powered-By
    "zap-10096",  # Timestamp Disclosure - Unix
    "zap-10106",  # HTTP Only Site
    "zap-10109",  # Modern Web Application
    "zap-10111",  # Authentication Request Identified
    "zap-10112",  # Session Management Response Identified
    "zap-10015",  # Re-examine Cache-control Directives
    "zap-10027",  # Information Disclosure - Suspicious Comments
    "zap-10054",  # Cookie without SameSite Attribute
    "zap-10010",  # Cookie No HttpOnly Flag
    "zap-10011",  # Cookie Without Secure Flag
    "zap-10017",  # Cross-Domain JavaScript Source File Inclusion
    "zap-10049",  # Storable and Cacheable Content
    "zap-10050",  # Retrieved from Cache
    "zap-10063",  # Permissions Policy Header Not Set
    "zap-90004",  # Insufficient Site Isolation Against Spectre
    "zap-90005",  # Sec-Fetch-* header missing
    "zap-3",      # Session ID in URL Rewrite
    "zap-2",      # Private IP Disclosure
    "zap-10104",  # User Agent Fuzzer
    "zap-90022",  # Application Error Disclosure
}

_SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

_RISK_MAP = {
    "high": "high",
    "medium": "medium",
    "low": "low",
    "informational": "info",
    "info": "info",
    "3": "high",
    "2": "medium",
    "1": "low",
    "0": "info",
}
_CONF_MAP = {
    "high": "high",
    "medium": "medium",
    "low": "low",
    "confirmed": "high",
    "false positive": "false_positive",
    "3": "high",
    "2": "medium",
    "1": "low",
    "0": "false_positive",
}


def _env_int(name: str, default: int, *, min_value: int = 1) -> int:
    raw = os.getenv(name)
    if raw is None or not str(raw).strip():
        return default
    try:
        return max(min_value, int(str(raw).strip()))
    except ValueError:
        return default


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not str(raw).strip():
        return default
    return str(raw).strip().lower() in ("1", "true", "yes", "on")


def _clean_short(text: Any, limit: int = 240) -> str:
    s = str(text or "").strip()
    if not s:
        return ""
    s = _SECRET_SNIPPET_RE.sub("[REDACTED]", s)
    s = re.sub(r"\s+", " ", s)
    return s[:limit]


def _origin_of(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}"


def _looks_like_openapi_spec(content_type: str, text: str) -> bool:
    ct = (content_type or "").lower()
    if "text/html" in ct or "application/xhtml" in ct:
        return False
    stripped = (text or "").lstrip()
    if not stripped:
        return False
    low_head = stripped[:200].lower()
    if low_head.startswith("<!doctype") or low_head.startswith("<html") or low_head.startswith("<!--"):
        return False

    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
        except Exception:
            return False
        return isinstance(obj, dict) and ("openapi" in obj or "swagger" in obj) and ("paths" in obj or "info" in obj)

    if yaml is not None:
        try:
            obj = yaml.safe_load(stripped)
        except Exception:
            obj = None
        if isinstance(obj, dict) and ("openapi" in obj or "swagger" in obj) and ("paths" in obj or "info" in obj):
            return True

    return bool(
        re.match(r"^(?:---\s*\n)?(?:#[^\n]*\n\s*)*(?:openapi|swagger)\s*:\s*['\"]?\d", stripped, re.IGNORECASE)
        and re.search(r"(?m)^paths\s*:", stripped)
    )


def discover_openapi_urls(
    target_url: str,
    discovered_urls: list[str] | None,
    nuclei_findings: list[dict[str, Any]] | None,
    *,
    allow_private: bool = False,
    validate_url: Callable[[str, bool], tuple[bool, bool, str | None]] | None = None,
    probe_common: bool = True,
    verify_spec: bool = True,
    rejected_out: list[str] | None = None,
) -> list[str]:
    base_p = urlparse(target_url)
    base_origin = _origin_of(target_url).lower()
    raw_candidates: list[str] = []
    seen: set[str] = set()

    def _consider(raw: Any) -> None:
        u = str(raw or "").strip()
        if not u:
            return
        p = urlparse(u)
        if p.scheme not in ("http", "https"):
            return
        if f"{p.scheme}://{p.netloc}".lower() != base_origin:
            return
        clean_u = p._replace(fragment="", query="").geturl()
        if clean_u in seen:
            return
        if not _OPENAPI_PATH_RE.search(p.path or ""):
            return
        if validate_url is not None:
            ok, _, _ = validate_url(clean_u, allow_private)
            if not ok:
                return
        seen.add(clean_u)
        raw_candidates.append(clean_u)

    for f in (nuclei_findings or []):
        if not isinstance(f, dict):
            continue
        blob = f"{f.get('rule_id') or ''} {f.get('title') or ''}".lower()
        if "swagger" in blob or "openapi" in blob:
            _consider(f.get("location"))

    for u in (discovered_urls or []):
        _consider(u)

    if not verify_spec:
        return raw_candidates[:3]

    if probe_common and base_p.scheme in ("http", "https") and base_p.netloc:
        origin = _origin_of(target_url)
        for path in _COMMON_SPEC_PATHS:
            _consider(f"{origin}{path}")

    verified: list[str] = []
    try:
        with httpx.Client(timeout=5.0, verify=False, follow_redirects=False) as client:
            for cand in raw_candidates:
                if len(verified) >= 3:
                    break
                try:
                    resp = client.get(cand)
                except Exception:
                    continue
                if resp.status_code != 200:
                    continue
                if _looks_like_openapi_spec(resp.headers.get("content-type", ""), resp.text[:512_000]):
                    verified.append(cand)
                elif rejected_out is not None:
                    rejected_out.append(cand)
    except Exception:
        pass

    return verified


def build_seed_urls(
    target_url: str,
    discovered_urls: list[str] | None,
    nuclei_findings: list[dict[str, Any]] | None,
    *,
    limit: int = 60,
) -> list[str]:
    origin = _origin_of(target_url)
    base_origin = origin.lower()
    root_url = f"{origin}/"
    seen: set[str] = {root_url}
    out: list[str] = []

    def _add(raw: Any, *, include_parent_for_spec: bool = False) -> None:
        u = str(raw or "").strip()
        if not u:
            return
        pu = urlparse(u)
        if pu.scheme not in ("http", "https"):
            return
        if f"{pu.scheme}://{pu.netloc}".lower() != base_origin:
            return
        clean = pu._replace(fragment="").geturl()
        if re.search(_SENSITIVE_EXCLUDE_REGEX, clean, re.IGNORECASE):
            return
        if re.search(_STATIC_EXCLUDE_REGEX, pu.path or "", re.IGNORECASE):
            return
        if _NOISE_URL_RE.search(clean):
            return
        if clean not in seen and len(out) < limit:
            seen.add(clean)
            out.append(clean)
        if include_parent_for_spec and _OPENAPI_PATH_RE.search(pu.path or ""):
            parent_path = (pu.path.rsplit("/", 1)[0] or "") + "/"
            parent_url = f"{pu.scheme}://{pu.netloc}{parent_path}"
            if parent_url not in seen and len(out) < limit:
                seen.add(parent_url)
                out.append(parent_url)

    for f in (nuclei_findings or []):
        if isinstance(f, dict):
            _add(f.get("location"), include_parent_for_spec=True)

    for u in (discovered_urls or []):
        _add(u, include_parent_for_spec=True)

    return out


_JS_SCRIPT_SRC_RE = re.compile(r"""<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_JS_API_PATH_RE = re.compile(
    r"""['"`](/?(?:api|rest|graphql|auth|oauth|v[1-9])/[A-Za-z0-9_./-]{2,80})['"`]"""
)
_JS_SKIP_BUNDLE_RE = re.compile(
    r"(?:swagger-ui|polyfill|zone\.js|gtag|analytics|clarity|hotjar|\.map(?:\?|$))",
    re.IGNORECASE,
)
_JS_MUTATING_DENY_RE = re.compile(
    r"(?:logout|signout|sign-out|register|signup|sign-up|reset|forgot|delete|remove|drop|destroy|change-password|update-password)",
    re.IGNORECASE,
)
_JS_AUTH_LOGIN_RE = re.compile(
    r"^/(?:api|rest|auth|oauth|v[1-9])(?:/[A-Za-z0-9_-]+){0,3}/(?:login|signin|sign-in|authenticate)$",
    re.IGNORECASE,
)


def discover_js_endpoints(
    target_url: str,
    *,
    existing_urls: set[str] | None = None,
    max_bundles: int = 10,
    max_bundle_bytes: int = 10 * 1024 * 1024,
    max_total_bytes: int = 20 * 1024 * 1024,
    seed_limit: int = 12,
    auth_probe_limit: int = 3,
    verify_live: bool = True,
) -> dict[str, Any]:
    """Generically discover live API GET routes & auth login POST endpoints from same-origin JS bundles."""
    from urllib.parse import urljoin as _urljoin
    from urllib.parse import urlparse as _urlparse

    import httpx as _httpx

    origin = _origin_of(target_url)
    base_origin = origin.lower()
    seen_existing = {str(u).split("#", 1)[0] for u in (existing_urls or set())}
    result: dict[str, Any] = {
        "bundles_scanned": 0,
        "candidates_found": 0,
        "api_urls": [],
        "auth_probes": [],
    }

    def _stream_text(client: _httpx.Client, url: str, byte_cap: int) -> str | None:
        try:
            with client.stream("GET", url, timeout=12.0, follow_redirects=True) as resp:
                if resp.status_code != 200:
                    return None
                chunks: list[bytes] = []
                got = 0
                for chunk in resp.iter_bytes(65536):
                    if not chunk:
                        continue
                    remaining = byte_cap - got
                    if remaining <= 0:
                        break
                    chunks.append(chunk[:remaining])
                    got += min(len(chunk), remaining)
                    if got >= byte_cap:
                        break
                return b"".join(chunks).decode("utf-8", errors="ignore")
        except Exception:
            return None

    candidate_api: list[str] = []
    seen_api: set[str] = set()
    auth_map: dict[str, str] = {}

    with _httpx.Client(verify=False, headers={"User-Agent": "IronGuard-DAST/1.0"}) as client:
        html = _stream_text(client, f"{origin}/", 512 * 1024) or ""
        bundle_urls: list[str] = []
        seen_bundles: set[str] = set()
        for src in _JS_SCRIPT_SRC_RE.findall(html):
            full = _urljoin(f"{origin}/", src.strip())
            pu = _urlparse(full)
            if pu.scheme not in ("http", "https"):
                continue
            if f"{pu.scheme}://{pu.netloc}".lower() != base_origin:
                continue
            clean_b = pu._replace(fragment="").geturl()
            if _JS_SKIP_BUNDLE_RE.search(pu.path or ""):
                continue
            if clean_b not in seen_bundles:
                seen_bundles.add(clean_b)
                bundle_urls.append(clean_b)
            if len(bundle_urls) >= max_bundles:
                break

        total_bytes = 0
        for burl in bundle_urls:
            if total_bytes >= max_total_bytes:
                break
            cap = min(max_bundle_bytes, max_total_bytes - total_bytes)
            js_text = _stream_text(client, burl, cap)
            if not js_text:
                continue
            result["bundles_scanned"] += 1
            total_bytes += len(js_text.encode("utf-8", errors="ignore"))

            for m in _JS_API_PATH_RE.finditer(js_text):
                raw_p = m.group(1).strip()
                if not raw_p.startswith("/"):
                    raw_p = "/" + raw_p
                if ".." in raw_p or "//" in raw_p or (raw_p.endswith("/") and raw_p != "/graphql/"):
                    continue
                if re.search(_STATIC_EXCLUDE_REGEX, raw_p, re.IGNORECASE):
                    continue
                if re.search(_SENSITIVE_EXCLUDE_REGEX, raw_p, re.IGNORECASE):
                    continue
                if _JS_MUTATING_DENY_RE.search(raw_p):
                    continue
                if _NOISE_URL_RE.search(raw_p):
                    continue

                full_api = f"{origin}{raw_p}"
                if _JS_AUTH_LOGIN_RE.match(raw_p):
                    if full_api not in auth_map and len(auth_map) < auth_probe_limit:
                        w_start = max(0, m.start() - 350)
                        w_end = min(len(js_text), m.end() + 350)
                        ctx = js_text[w_start:w_end].lower()
                        field = "username" if ("username" in ctx and "email" not in ctx) else "email"
                        auth_map[full_api] = field
                    continue

                if full_api not in seen_api and full_api not in seen_existing:
                    seen_api.add(full_api)
                    candidate_api.append(full_api)

        result["candidates_found"] = len(candidate_api) + len(auth_map)
        result["auth_probes"] = [{"url": u, "field": f} for u, f in auth_map.items()]

        if not verify_live:
            result["api_urls"] = candidate_api[:seed_limit]
            return result

        # Filter out 404/405 and SPA HTML fallbacks so Active Scan only receives real API endpoints
        verified: list[str] = []
        for api_u in candidate_api[: max(seed_limit * 3, 30)]:
            if len(verified) >= seed_limit:
                break
            try:
                r = client.get(api_u, timeout=4.0, follow_redirects=False)
                ct = (r.headers.get("content-type") or "").lower()
                if r.status_code in (401, 403):
                    verified.append(api_u)
                elif r.status_code in (200, 201, 204, 301, 302, 400):
                    if "text/html" not in ct:
                        verified.append(api_u)
            except Exception:
                continue
        result["api_urls"] = verified

    return result


def _zap_call(
    client: httpx.Client,
    base_api: str,
    path: str,
    params: dict[str, Any] | None = None,
    *,
    timeout: float = 40.0,
) -> dict[str, Any]:
    try:
        resp = client.get(f"{base_api}{path}", params=params or {}, timeout=timeout)
    except httpx.TimeoutException as exc:
        raise RuntimeError(f"timeout ({timeout:.0f}s) on {path}") from exc
    if resp.status_code >= 400:
        raise RuntimeError(f"HTTP {resp.status_code} on {path}: {resp.text[:220]}")
    data = resp.json()
    if not isinstance(data, dict):
        raise ValueError(f"Unexpected ZAP response for {path}")
    return data


def _normalize_alert(alert: dict[str, Any], target_url: str) -> dict[str, Any]:
    plugin_id = str(alert.get("pluginId") or alert.get("pluginid") or "unknown").strip()
    rule_id = f"zap-{plugin_id}" if not plugin_id.lower().startswith("zap-") else plugin_id
    title = _clean_short(alert.get("alert") or alert.get("name") or rule_id, 250)
    url = str(alert.get("url") or target_url).strip()[:300]
    risk_raw = str(alert.get("risk") or "info").strip().lower()
    sev = _RISK_MAP.get(risk_raw, "info")
    conf_raw = str(alert.get("confidence") or "medium").strip().lower()
    conf = _CONF_MAP.get(conf_raw, "medium")

    method = str(alert.get("method") or "GET").strip().upper()[:12]
    param = str(alert.get("param") or "").strip()[:100]
    matcher = f"{method}:{param}" if param else method

    cwes: list[str] = []
    cwe_raw = str(alert.get("cweid") or "").strip()
    if cwe_raw.isdigit() and int(cwe_raw) > 0:
        cwes.append(f"CWE-{cwe_raw}")

    wasc_raw = str(alert.get("wascid") or "").strip()
    meta: dict[str, Any] = {
        "plugin_id": plugin_id,
        "confidence": conf,
        "matcher": matcher,
        "category": "dast",
        "method": method,
    }
    if param:
        meta["param"] = param
    if wasc_raw.isdigit() and int(wasc_raw) > 0:
        meta["wasc_id"] = wasc_raw
    evidence = _clean_short(alert.get("evidence"), 120)
    if evidence:
        meta["evidence"] = evidence
    desc = _clean_short(alert.get("description"), 260)
    if desc:
        meta["description"] = desc
    sol = _clean_short(alert.get("solution"), 260)
    if sol:
        meta["solution"] = sol

    return {
        "source_tool": "zap",
        "category": "dast",
        "language": None,
        "rule_id": rule_id,
        "title": title,
        "location": url,
        "original_severity": sev,
        "adjusted_severity": sev,
        "triage_status": "code_review",
        "cwe_list": cwes,
        "metadata_json": meta,
    }


def _finalize_folded_buckets(
    buckets: dict[str, dict[str, Any]],
    root_url: str,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for rule_id, b in buckets.items():
        rep = dict(b["rep"])
        meta = dict(rep.get("metadata_json") or {})
        urls: list[str] = b["urls"]
        cnt = len(urls)
        meta["affected_urls_count"] = cnt
        meta["sample_urls"] = urls[:10]
        if cnt > 1:
            meta["matcher"] = "site-wide"
            rep["location"] = root_url
            suffix = f" ({cnt} URLs)"
            base_title = str(rep.get("title") or rule_id)
            rep["title"] = f"{base_title[: 250 - len(suffix)]}{suffix}"
        rep["metadata_json"] = meta
        out.append(rep)
    return out


def _fetch_all_alerts(client: httpx.Client, base_api: str, base_origin: str) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    start = 0
    page_size = 500
    while True:
        res = _zap_call(
            client,
            base_api,
            "/JSON/core/view/alerts/",
            {"baseurl": base_origin, "start": start, "count": page_size},
            timeout=30.0,
        )
        batch = res.get("alerts") or []
        if not isinstance(batch, list) or not batch:
            break
        alerts.extend(a for a in batch if isinstance(a, dict))
        if len(batch) < page_size or start >= 5000:
            break
        start += len(batch)
    return alerts


def run_zap_scan(
    target_url: str,
    *,
    scan_id: str = "",
    discovered_urls: list[str] | None = None,
    nuclei_findings: list[dict[str, Any]] | None = None,
    allow_private: bool = False,
    validate_url: Callable[[str, bool], tuple[bool, bool, str | None]] | None = None,
    on_finding: Callable[[dict[str, Any]], None] | None = None,
    on_tool_done: Callable[[str], None] | None = None,
    on_progress: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    api_url = os.getenv("ZAP_API_URL", "http://zap:8080").strip().rstrip("/")
    api_key = os.getenv("ZAP_API_KEY", "").strip()
    spider_timeout = _env_int("ZAP_SPIDER_TIMEOUT_SEC", 120)
    ajax_enabled = _env_bool("ZAP_AJAX_SPIDER_ENABLED", True)
    ajax_timeout = _env_int("ZAP_AJAX_SPIDER_TIMEOUT_SEC", 210)
    ajax_max_depth = _env_int("ZAP_AJAX_MAX_DEPTH", 6, min_value=0)
    ajax_max_states = _env_int("ZAP_AJAX_MAX_STATES", 80, min_value=0)
    ajax_max_mins = _env_int("ZAP_AJAX_MAX_MINS", 3)
    ajax_click_once = _env_bool("ZAP_AJAX_CLICK_ONCE", True)
    ajax_stop_wait_sec = _env_int("ZAP_AJAX_STOP_WAIT_SEC", 60, min_value=5)
    ajax_browsers = _env_int("ZAP_AJAX_BROWSERS", 1, min_value=1)
    passive_wait = _env_int("ZAP_PASSIVE_WAIT_SEC", 60)
    ascan_enabled = _env_bool("ZAP_ASCAN_ENABLED", True)
    ascan_timeout = _env_int("ZAP_ASCAN_TIMEOUT_SEC", 660)
    ascan_threads = _env_int("ZAP_ASCAN_THREADS", 2)
    ascan_rule_mins = _env_int("ZAP_ASCAN_MAX_RULE_MINS", 2)
    openapi_enabled = _env_bool("ZAP_OPENAPI_ENABLED", True)

    warnings: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    seen_alert_keys: set[tuple[str, str, str]] = set()
    folded_buckets: dict[str, dict[str, Any]] = {}
    raw_alerts_seen = 0
    stats: dict[str, Any] = {
        "api_url": api_url,
        "openapi_candidates": [],
        "openapi_imported": [],
        "openapi_rejected_non_spec": [],
        "ajax_options_applied": [],
        "phase_durations_sec": {},
        "spider_status": "skipped",
        "seeded_urls_count": 0,
        "js_bundles_scanned": 0,
        "js_api_routes_found": 0,
        "js_api_seeded": 0,
        "js_auth_probes_sent": 0,
        "js_auth_probes_detail": [],
        "ajax_spider_status": "skipped",
        "ajax_spider_results": 0,
        "zap_urls_count": 0,
        "ascan_status": "skipped",
        "ajax_stop_wait_sec": 0.0,
        "drain_errors": 0,
        "last_drain_error": None,
        "cleanup_error": None,
        "raw_alerts_seen": 0,
        "alerts_folded_dropped": 0,
        "alerts_collected": 0,
    }

    if not api_key:
        warnings.append({
            "stage": "zap",
            "type": "zap_unavailable",
            "message": "ZAP_API_KEY is not configured; deep ZAP scan was skipped.",
        })
        return {"findings": [], "warnings": warnings, "tools_executed": [], "stats": stats}

    base_origin = _origin_of(target_url)
    root_url = f"{base_origin}/"
    netloc = urlparse(target_url).netloc
    safe_sid = re.sub(r"[^a-zA-Z0-9_-]", "", scan_id)[:24] or str(int(time.time()))
    ctx_name = f"ig_ctx_{safe_sid}"

    def _emit_prog(label: str, pct: int, force: bool = False) -> None:
        if on_progress:
            on_progress({
                "stage": "zap",
                "stage_label": label,
                "zap_percent": max(0, min(100, int(pct))),
                "force": force,
            })

    def _drain_alerts(client: httpx.Client, *, retries: int = 2) -> bool:
        nonlocal raw_alerts_seen
        raw_alerts = None
        for attempt in range(retries):
            try:
                raw_alerts = _fetch_all_alerts(client, api_url, base_origin)
                break
            except Exception as exc:
                stats["drain_errors"] = int(stats.get("drain_errors") or 0) + 1
                stats["last_drain_error"] = f"{exc.__class__.__name__}: {str(exc)[:180]}"
                if attempt + 1 < retries:
                    time.sleep(2.0)
        if raw_alerts is None:
            return False
        for a in raw_alerts:
            nf = _normalize_alert(a, root_url)
            loc = nf["location"]
            if _NOISE_URL_RE.search(loc):
                continue
            rule_id = nf["rule_id"]
            if rule_id in _FOLD_RULE_IDS:
                b = folded_buckets.get(rule_id)
                if b is None:
                    folded_buckets[rule_id] = {"rep": nf, "urls": [loc], "url_set": {loc}}
                    raw_alerts_seen += 1
                else:
                    if loc not in b["url_set"]:
                        b["url_set"].add(loc)
                        b["urls"].append(loc)
                        raw_alerts_seen += 1
                    if _SEV_RANK.get(nf["adjusted_severity"], 0) > _SEV_RANK.get(b["rep"]["adjusted_severity"], 0):
                        b["rep"] = nf
                continue

            key = (rule_id, loc, str(nf["metadata_json"].get("matcher") or ""))
            if key in seen_alert_keys:
                continue
            seen_alert_keys.add(key)
            raw_alerts_seen += 1
            findings.append(nf)
            if on_finding:
                on_finding(nf)
        return True

    folded_flushed = False
    def _flush_folded() -> None:
        nonlocal folded_flushed
        if folded_flushed:
            return
        folded_flushed = True
        for ff in _finalize_folded_buckets(folded_buckets, root_url):
            findings.append(ff)
            if on_finding:
                on_finding(ff)
        stats["raw_alerts_seen"] = raw_alerts_seen
        stats["alerts_collected"] = len(findings)
        stats["alerts_folded_dropped"] = max(0, raw_alerts_seen - len(findings))

    headers = {"X-ZAP-API-Key": api_key}
    try:
        with httpx.Client(headers=headers, timeout=45.0, verify=False) as client:
            try:
                ver = _zap_call(client, api_url, "/JSON/core/view/version/", timeout=8.0)
                stats["zap_version"] = ver.get("version")
            except Exception as exc:
                warnings.append({
                    "stage": "zap",
                    "type": "zap_unavailable",
                    "message": f"ZAP service unreachable at {api_url} ({exc.__class__.__name__}). Start it with: docker compose --profile zap up -d zap",
                })
                return {"findings": [], "warnings": warnings, "tools_executed": [], "stats": stats}

            _emit_prog("ZAP — تهيئة الجلسة ونطاق الفحص", 2, force=True)
            _zap_call(client, api_url, "/JSON/core/action/newSession/", {"name": f"ig_{safe_sid}", "overwrite": "true"})

            origin_regex = rf"^{re.escape(base_origin)}(?:/.*|\?.*|$)"
            ctx_res = _zap_call(client, api_url, "/JSON/context/action/newContext/", {"contextName": ctx_name})
            ctx_id = str(ctx_res.get("contextId") or "")
            _zap_call(client, api_url, "/JSON/context/action/includeInContext/", {"contextName": ctx_name, "regex": origin_regex})

            for ex_rx in (_SENSITIVE_EXCLUDE_REGEX, _STATIC_EXCLUDE_REGEX, *_NOISE_EXCLUDE_REGEXES):
                for ep in (
                    "/JSON/context/action/excludeFromContext/",
                    "/JSON/spider/action/excludeFromScan/",
                    "/JSON/ascan/action/excludeFromScan/",
                ):
                    try:
                        p = {"contextName": ctx_name, "regex": ex_rx} if "context" in ep else {"regex": ex_rx}
                        _zap_call(client, api_url, ep, p)
                    except Exception:
                        pass

            for ex_rx in _ASCAN_EXTRA_EXCLUDE_REGEXES:
                try:
                    _zap_call(client, api_url, "/JSON/ascan/action/excludeFromScan/", {"regex": ex_rx})
                except Exception:
                    pass

            # Seed target, clean Katana URLs, Nuclei locations & parent dir of OpenAPI/Swagger UI
            _zap_call(client, api_url, "/JSON/core/action/accessUrl/", {"url": root_url, "followRedirects": "true"})
            seed_urls = build_seed_urls(target_url, discovered_urls, nuclei_findings, limit=60)
            stats["seeded_urls_count"] = len(seed_urls)
            for u in seed_urls:
                try:
                    _zap_call(client, api_url, "/JSON/core/action/accessUrl/", {"url": u, "followRedirects": "false"}, timeout=10.0)
                except Exception:
                    pass

            # Generic JS bundle API/Auth route discovery (avoids stressing AJAX Spider)
            if _env_bool("ZAP_JS_DISCOVERY", True):
                try:
                    import json as _json
                    js_limit = _env_int("ZAP_JS_SEED_LIMIT", 12, min_value=0)
                    auth_limit = _env_int("ZAP_JS_AUTH_PROBE_LIMIT", 3, min_value=0) if _env_bool("ZAP_JS_PROBE_AUTH", True) else 0
                    js_info = discover_js_endpoints(
                        target_url,
                        existing_urls=set(seed_urls) | {root_url},
                        seed_limit=js_limit,
                        auth_probe_limit=auth_limit,
                        verify_live=True,
                    )
                    stats["js_bundles_scanned"] = int(js_info.get("bundles_scanned") or 0)
                    stats["js_api_routes_found"] = int(js_info.get("candidates_found") or 0)
                    for js_u in (js_info.get("api_urls") or []):
                        try:
                            _zap_call(client, api_url, "/JSON/core/action/accessUrl/", {"url": js_u, "followRedirects": "false"}, timeout=10.0)
                            stats["js_api_seeded"] = int(stats.get("js_api_seeded") or 0) + 1
                        except Exception:
                            pass
                    for ap in (js_info.get("auth_probes") or []):
                        p_url = str(ap.get("url") or "")
                        p_field = str(ap.get("field") or "email")
                        pu = urlparse(p_url)
                        if pu.scheme not in ("http", "https") or f"{pu.scheme}://{pu.netloc}".lower() != base_origin.lower():
                            continue
                        payload = {p_field: "ironguard-probe@example.invalid", "password": "ProbePassword!1"}
                        body_bytes = _json.dumps(payload).encode("utf-8")
                        raw_req = (
                            f"POST {pu.path or '/'} HTTP/1.1\r\n"
                            f"Host: {pu.netloc}\r\n"
                            f"Content-Type: application/json\r\n"
                            f"Accept: application/json, text/plain, */*\r\n"
                            f"Content-Length: {len(body_bytes)}\r\n"
                            f"Connection: close\r\n"
                            f"\r\n"
                            f"{body_bytes.decode('utf-8')}"
                        )
                        try:
                            sr = _zap_call(
                                client,
                                api_url,
                                "/JSON/core/action/sendRequest/",
                                {"request": raw_req, "followRedirects": "false"},
                                timeout=15.0,
                            )
                            s_list = sr.get("sendRequest") or []
                            hdr = str((s_list[0] or {}).get("responseHeader") or "") if s_list and isinstance(s_list[0], dict) else ""
                            code_m = re.match(r"HTTP/\S+\s+(\d{3})", hdr)
                            code = int(code_m.group(1)) if code_m else None
                            stats["js_auth_probes_sent"] = int(stats.get("js_auth_probes_sent") or 0) + 1
                            stats["js_auth_probes_detail"].append({"url": p_url, "field": p_field, "status": code})
                        except Exception as _pe:
                            stats["js_auth_probes_detail"].append({"url": p_url, "field": p_field, "error": str(_pe)[:100]})
                except Exception as _je:
                    stats["js_discovery_error"] = f"{_je.__class__.__name__}: {str(_je)[:140]}"

            # OpenAPI / Swagger import (strictly validated JSON/YAML, never HTML)
            if openapi_enabled:
                rejected_specs: list[str] = []
                spec_urls = discover_openapi_urls(
                    target_url,
                    discovered_urls,
                    nuclei_findings,
                    allow_private=allow_private,
                    validate_url=validate_url,
                    rejected_out=rejected_specs,
                )
                stats["openapi_candidates"] = spec_urls
                stats["openapi_rejected_non_spec"] = rejected_specs
                if spec_urls:
                    _emit_prog(f"ZAP — استيراد OpenAPI/Swagger ({len(spec_urls)})", 8, force=True)
                for spec_url in spec_urls:
                    imported = False
                    last_err = ""
                    param_attempts = [
                        {"url": spec_url, "hostOverride": netloc, **({"contextId": ctx_id} if ctx_id else {})},
                        {"url": spec_url, "hostOverride": netloc},
                        {"url": spec_url},
                    ]
                    for pa in param_attempts:
                        try:
                            res = _zap_call(client, api_url, "/JSON/openapi/action/importUrl/", pa, timeout=45.0)
                            imp = res.get("importUrl")
                            if imp is None or not str(imp).lower().startswith("error"):
                                stats["openapi_imported"].append(spec_url)
                                imported = True
                                break
                            last_err = str(imp)[:160]
                        except Exception as exc:
                            last_err = str(exc)[:220]
                    if not imported:
                        warnings.append({
                            "stage": "zap_openapi",
                            "type": "openapi_import_failed",
                            "message": f"Failed to import OpenAPI spec {spec_url}: {last_err}",
                        })

            # Traditional Spider
            _t_spider = time.monotonic()
            _emit_prog("ZAP — الزحف التقليدي (Spider)", 15, force=True)
            try:
                sp_res = _zap_call(
                    client,
                    api_url,
                    "/JSON/spider/action/scan/",
                    {"url": root_url, "maxChildren": "40", "recurse": "true", "contextName": ctx_name, "subtreeOnly": "false"},
                )
                sp_id = str(sp_res.get("scan") or "")
                deadline = time.monotonic() + spider_timeout
                last_pct = 0
                while time.monotonic() < deadline:
                    st = _zap_call(client, api_url, "/JSON/spider/view/status/", {"scanId": sp_id})
                    pct = int(st.get("status") or 0)
                    last_pct = pct
                    _emit_prog(f"ZAP — الزحف التقليدي ({pct}%)", 15 + round(pct * 0.15))
                    if pct >= 100:
                        stats["spider_status"] = "completed"
                        break
                    time.sleep(2.0)
                else:
                    stats["spider_status"] = f"timeout_{last_pct}pct"
                    try:
                        _zap_call(client, api_url, "/JSON/spider/action/stop/", {"scanId": sp_id})
                    except Exception:
                        pass
                    warnings.append({
                        "stage": "zap_spider",
                        "type": "timeout",
                        "message": f"ZAP traditional spider exceeded {spider_timeout}s (stopped at {last_pct}%).",
                    })
            except Exception as exc:
                stats["spider_status"] = "error"
                warnings.append({"stage": "zap_spider", "type": "exec_error", "message": f"ZAP spider error: {exc}"})

            stats["phase_durations_sec"]["spider"] = round(time.monotonic() - _t_spider, 1)
            # AJAX Spider (SPA discovery with bounded crawl depth/states)
            _t_ajax = time.monotonic()
            if ajax_enabled:
                for opt_path, opt_params, tag in (
                    ("/JSON/ajaxSpider/action/setOptionMaxCrawlDepth/", {"Integer": str(ajax_max_depth)}, f"maxCrawlDepth={ajax_max_depth}"),
                    ("/JSON/ajaxSpider/action/setOptionMaxCrawlStates/", {"Integer": str(ajax_max_states)}, f"maxCrawlStates={ajax_max_states}"),
                    ("/JSON/ajaxSpider/action/setOptionMaxDuration/", {"Integer": str(ajax_max_mins)}, f"maxDuration={ajax_max_mins}"),
                    ("/JSON/ajaxSpider/action/setOptionNumberOfBrowsers/", {"Integer": str(ajax_browsers)}, f"numberOfBrowsers={ajax_browsers}"),
                    ("/JSON/ajaxSpider/action/setOptionClickElemsOnce/", {"Boolean": "true" if ajax_click_once else "false"}, f"clickElemsOnce={str(ajax_click_once).lower()}"),
                ):
                    try:
                        _zap_call(client, api_url, opt_path, opt_params)
                        stats["ajax_options_applied"].append(tag)
                    except Exception:
                        pass

                _emit_prog("ZAP — الزحف الذكي للتطبيقات (AJAX Spider)", 32, force=True)
                try:
                    _zap_call(
                        client,
                        api_url,
                        "/JSON/ajaxSpider/action/scan/",
                        {"url": root_url, "inScope": "true", "contextName": ctx_name, "subtreeOnly": "false"},
                    )
                    deadline = time.monotonic() + ajax_timeout
                    while time.monotonic() < deadline:
                        st = _zap_call(client, api_url, "/JSON/ajaxSpider/view/status/")
                        cur_state = str(st.get("status") or "").lower()
                        elapsed = ajax_timeout - max(0.0, deadline - time.monotonic())
                        frac = min(0.95, elapsed / max(1, ajax_timeout))
                        _emit_prog("ZAP — AJAX Spider قيد التشغيل", 32 + round(frac * 22))
                        if cur_state != "running":
                            stats["ajax_spider_status"] = cur_state or "stopped"
                            break
                        time.sleep(3.0)
                    else:
                        stats["ajax_spider_status"] = "timeout"
                        try:
                            _zap_call(client, api_url, "/JSON/ajaxSpider/action/stop/", timeout=30.0)
                        except Exception:
                            pass
                        _emit_prog("ZAP — انتظار توقّف AJAX Spider", 54, force=True)
                        _t_sw = time.monotonic()
                        sw_deadline = _t_sw + ajax_stop_wait_sec
                        while time.monotonic() < sw_deadline:
                            try:
                                _st_w = _zap_call(client, api_url, "/JSON/ajaxSpider/view/status/", timeout=15.0)
                                if str(_st_w.get("status") or "").lower() != "running":
                                    break
                            except Exception:
                                pass
                            time.sleep(2.0)
                        stats["ajax_stop_wait_sec"] = round(time.monotonic() - _t_sw, 1)
                        warnings.append({
                            "stage": "zap_ajax_spider",
                            "type": "timeout",
                            "message": f"ZAP AJAX spider exceeded {ajax_timeout}s; proceeding with discovered URLs.",
                        })
                except Exception as exc:
                    stats["ajax_spider_status"] = "error"
                    warnings.append({
                        "stage": "zap_ajax_spider",
                        "type": "exec_error",
                        "message": f"ZAP AJAX spider failed (continuing without it): {exc}",
                    })

            stats["phase_durations_sec"]["ajax_spider"] = round(time.monotonic() - _t_ajax, 1)
            try:
                ar = _zap_call(client, api_url, "/JSON/ajaxSpider/view/numberOfResults/")
                stats["ajax_spider_results"] = int(ar.get("numberOfResults") or 0)
            except Exception:
                pass
            try:
                ur = _zap_call(client, api_url, "/JSON/core/view/urls/", {"baseurl": base_origin})
                stats["zap_urls_count"] = len(ur.get("urls") or [])
            except Exception:
                pass

            # Passive Scan drain
            _t_pscan = time.monotonic()
            _emit_prog("ZAP — إكمال التحليل السلبي (Passive Scan)", 56, force=True)
            ps_deadline = time.monotonic() + passive_wait
            while time.monotonic() < ps_deadline:
                try:
                    ps = _zap_call(client, api_url, "/JSON/pscan/view/recordsToScan/")
                    rem = int(ps.get("recordsToScan") or 0)
                    if rem <= 0:
                        break
                    _emit_prog(f"ZAP — تحليل سلبي (متبقٍ {rem})", 58)
                except Exception:
                    break
                time.sleep(2.0)
            _drain_alerts(client)

            stats["phase_durations_sec"]["passive_drain"] = round(time.monotonic() - _t_pscan, 1)
            # Active Scan
            _t_ascan = time.monotonic()
            if ascan_enabled:
                _emit_prog("ZAP — الفحص النشط للثغرات (Active Scan)", 62, force=True)
                try:
                    max_mins = max(1, int(round(ascan_timeout / 60.0)))
                    for opt_path, opt_val in (
                        ("/JSON/ascan/action/setOptionMaxScanDurationInMins/", max_mins),
                        ("/JSON/ascan/action/setOptionMaxRuleDurationInMins/", ascan_rule_mins),
                        ("/JSON/ascan/action/setOptionThreadPerHost/", ascan_threads),
                    ):
                        try:
                            _zap_call(client, api_url, opt_path, {"Integer": str(opt_val)})
                        except Exception:
                            pass

                    as_params: dict[str, Any] = {
                        "url": root_url,
                        "recurse": "true",
                        "inScopeOnly": "true",
                    }
                    if ctx_id:
                        as_params["contextId"] = ctx_id
                    as_res = _zap_call(client, api_url, "/JSON/ascan/action/scan/", as_params, timeout=60.0)
                    as_id = str(as_res.get("scan") or "")
                    deadline = time.monotonic() + ascan_timeout
                    last_pct = 0
                    last_drain = time.monotonic()
                    while time.monotonic() < deadline:
                        st = _zap_call(client, api_url, "/JSON/ascan/view/status/", {"scanId": as_id})
                        pct = int(st.get("status") or 0)
                        last_pct = pct
                        _emit_prog(f"ZAP — الفحص النشط ({pct}%)", 62 + round(pct * 0.36))
                        if time.monotonic() - last_drain >= 15.0:
                            _drain_alerts(client)
                            last_drain = time.monotonic()
                        if pct >= 100:
                            stats["ascan_status"] = "completed"
                            break
                        time.sleep(4.0)
                    else:
                        stats["ascan_status"] = f"timeout_{last_pct}pct"
                        try:
                            _zap_call(client, api_url, "/JSON/ascan/action/stop/", {"scanId": as_id})
                        except Exception:
                            pass
                        warnings.append({
                            "stage": "zap_ascan",
                            "type": "timeout",
                            "message": f"ZAP active scan exceeded {ascan_timeout}s (stopped at {last_pct}%); partial alerts were saved.",
                        })
                except Exception as exc:
                    stats["ascan_status"] = "error"
                    warnings.append({
                        "stage": "zap_ascan",
                        "type": "exec_error",
                        "message": f"ZAP active scan error: {exc}",
                    })

            stats["phase_durations_sec"]["ascan"] = round(time.monotonic() - _t_ascan, 1)
            final_drain_ok = _drain_alerts(client, retries=3)
            if not final_drain_ok and raw_alerts_seen == 0:
                warnings.append({
                    "stage": "zap_alerts",
                    "type": "drain_failed",
                    "message": f"Failed to retrieve ZAP alerts: {stats.get('last_drain_error') or 'unknown'}",
                })
            _flush_folded()

            try:
                try:
                    _zap_call(client, api_url, "/JSON/ajaxSpider/action/stop/", timeout=15.0)
                except Exception:
                    pass
                _zap_call(client, api_url, "/JSON/core/action/newSession/", {"name": "idle", "overwrite": "true"}, timeout=30.0)
            except Exception as _ce:
                stats["cleanup_error"] = f"{_ce.__class__.__name__}: {str(_ce)[:140]}"

    except Exception as exc:
        warnings.append({"stage": "zap", "type": "exec_error", "message": f"ZAP execution error: {exc}"})
    finally:
        _flush_folded()

    if on_tool_done:
        on_tool_done("zap")
    _emit_prog("انتهى الفحص العميق (ZAP)", 100, force=True)

    return {
        "findings": findings,
        "warnings": warnings,
        "tools_executed": ["zap"],
        "stats": stats,
    }
