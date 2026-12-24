from __future__ import annotations

import ipaddress
import json
import os
import queue
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urljoin, urlparse

import httpx

METADATA_IPS = {"169.254.169.254", "fd00:ec2::254"}
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")

STATIC_EXTS = (
    ".css", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".map", ".pdf", ".zip",
)
JUNK_PATH_TOKENS = (
    "/_next/", "/next_static/", "/node_modules/", "/static/chunks/",
    "/chunks/", "/components/", "/next-devtools/", "/shared/lib/", "/server/dev/",
)
SENSITIVE_PATH_TOKENS = (
    "logout", "signout", "sign-out", "delete", "remove", "destroy",
    "student-sync", "/sync", "/import", "/export", "/reset", "/drop",
)
HTTP_STATUS_RE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})\b")


def _safe_int(val: Any, default: int = 0) -> int:
    try:
        if val is None or val == "":
            return default
        return int(float(str(val).strip()))
    except (TypeError, ValueError):
        return default


def _resolve_and_validate_url(url: str, allow_private: bool) -> tuple[bool, bool, str | None]:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False, False, "invalid_url_scheme_or_host"
    host = parsed.hostname.lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return False, False, f"dns_resolution_failed: {exc}"

    is_local_or_private = host in {"localhost", "host.docker.internal"}
    for info in infos:
        ip_str = info[4][0]
        if ip_str in METADATA_IPS:
            return False, False, f"blocked_metadata_ip: {ip_str}"
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        is_cgnat = isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in CGNAT_NET
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or is_cgnat:
            is_local_or_private = True
            if not allow_private:
                return False, False, f"blocked_private_target_ip: {ip_str}"
        if ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified:
            if not allow_private:
                return False, False, f"blocked_reserved_ip: {ip_str}"

    target_is_local_http = (parsed.scheme == "http") and is_local_or_private
    return True, target_is_local_http, None


def _preflight_check(url: str, allow_private: bool) -> tuple[bool, int | None, bool, str | None]:
    current = url
    target_is_local_http = False
    for _ in range(4):
        ok, is_local_http, err = _resolve_and_validate_url(current, allow_private)
        if not ok:
            return False, None, False, err
        target_is_local_http = target_is_local_http or is_local_http
        try:
            with httpx.Client(timeout=10.0, verify=False, follow_redirects=False) as client:
                resp = client.get(current, headers={"User-Agent": "IronGuard-Ai/MVP"})
        except httpx.HTTPError as exc:
            return False, None, target_is_local_http, f"preflight_error: {exc.__class__.__name__}"

        if resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("location"):
            current = urljoin(current, resp.headers["location"])
            continue
        return True, resp.status_code, target_is_local_http, None

    return False, None, target_is_local_http, "too_many_redirects"


from urllib.parse import unquote as _url_unquote

_BAD_PATH_CHARS_RE = re.compile(r"[\x00-\x1f\x7f`()\[\]{}<>\"'|;*^$\\\s]")
_MIME_PATH_RE = re.compile(
    r"(?i)^/(?:application/(?:vnd\.|x-|octet-stream|json|xml|pdf|javascript|ecmascript|rtf|zip|gzip)"
    r"|multipart/|font/|model/"
    r"|text/(?:plain|html|css|csv|xml|javascript|event-stream)?$"
    r"|image/(?:png|jpeg|jpg|gif|svg|webp|ico|bmp)?$"
    r"|audio/(?:mpeg|ogg|wav|mp4)?$"
    r"|video/(?:mp4|webm|ogg)?$)"
)
_UA_TOKEN_PATH_RE = re.compile(
    r"^/(?:Edge|Trident|MSIE|Chrome|Firefox|Safari|Gecko|WebKit|AppleWebKit|Opera|OPR)/?$"
)


def _filter_urls(raw_urls: list[str], base_url: str) -> tuple[list[str], list[str], list[str]]:
    base_host = (urlparse(base_url).hostname or "").lower()
    clean: list[str] = []
    seen_clean: set[str] = set()
    params: list[str] = []
    seen_param_sigs: set[tuple[str, str, str, tuple[str, ...]]] = set()
    skipped: list[str] = []

    for line in raw_urls:
        u = line.strip()
        if not u:
            continue
        p = urlparse(u)
        if p.scheme not in ("http", "https") or (p.hostname or "").lower() != base_host:
            continue
        decoded_path = _url_unquote(_url_unquote(p.path))
        path_lower = p.path.lower()
        if (
            path_lower == "/_next"
            or "%5c" in path_lower
            or "\\" in path_lower
            or "://" in decoded_path
            or _BAD_PATH_CHARS_RE.search(decoded_path)
            or _MIME_PATH_RE.match(decoded_path)
            or _UA_TOKEN_PATH_RE.match(decoded_path)
            or any(tok in path_lower for tok in JUNK_PATH_TOKENS)
            or path_lower.endswith(STATIC_EXTS)
        ):
            continue
        if any(tok in path_lower for tok in SENSITIVE_PATH_TOKENS):
            if u not in skipped:
                skipped.append(u)
            continue
        no_frag = p._replace(fragment="").geturl()
        if no_frag not in seen_clean:
            seen_clean.add(no_frag)
            clean.append(no_frag)
        if p.query:
            keys = tuple(sorted(parse_qs(p.query).keys()))
            sig = (p.scheme, p.netloc, p.path, keys)
            if keys and not any(_BAD_PATH_CHARS_RE.search(k) for k in keys) and sig not in seen_param_sigs:
                seen_param_sigs.add(sig)
                params.append(no_frag)

    if base_url not in seen_clean:
        clean.insert(0, base_url)
    return clean[:40], params[:15], skipped[:100]


_DYNAMIC_SEG_RE = re.compile(
    r"^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}|[A-Za-z0-9_-]{24,})$",
    re.IGNORECASE,
)


def _select_header_urls(clean_urls: list[str], base_url: str, limit: int = 12) -> list[str]:
    selected: list[str] = []
    seen_patterns: set[tuple[str, str, tuple[str, ...]]] = set()

    def _sig(u: str) -> tuple[str, str, tuple[str, ...]]:
        p = urlparse(u)
        segs = tuple(
            "{id}" if _DYNAMIC_SEG_RE.match(s) else s.lower()
            for s in p.path.split("/")
            if s
        )
        return (p.scheme, p.netloc.lower(), segs)

    def _depth(u: str) -> tuple[int, int]:
        p = urlparse(u)
        segs = [s for s in p.path.split("/") if s]
        return (len(segs), len(u))

    ordered = sorted(clean_urls, key=_depth)
    if base_url:
        ordered = [base_url] + [u for u in ordered if u != base_url]

    for u in ordered:
        s = _sig(u)
        if s in seen_patterns:
            continue
        seen_patterns.add(s)
        selected.append(u)
        if len(selected) >= limit:
            break
    return selected


def _parse_nuclei_finding(obj: dict[str, Any]) -> dict[str, Any]:
    info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
    classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
    resp_raw = str(obj.get("response") or "")
    m_status = HTTP_STATUS_RE.match(resp_raw)
    http_status = int(m_status.group(1)) if m_status else None
    extracted = obj.get("extracted-results") if isinstance(obj.get("extracted-results"), list) else []
    safe_extracted = [str(x)[:120] for x in extracted[:5]]
    rule_id = str(obj.get("template-id") or "nuclei-unknown")
    location = str(obj.get("matched-at") or obj.get("host") or "")
    matcher_name = str(obj.get("matcher-name") or "").strip()
    title_str = str(info.get("name") or rule_id)
    meta: dict[str, Any] = {
        "matcher": obj.get("matcher-name"),
        "tags": info.get("tags") if isinstance(info.get("tags"), list) else [],
        "http_status": http_status,
    }
    if rule_id == "http-missing-security-headers":
        lp = urlparse(location)
        if lp.scheme in ("http", "https") and lp.netloc:
            meta["matched_path"] = (lp.path or "/")[:180]
            location = f"{lp.scheme}://{lp.netloc}"
        if matcher_name and matcher_name.lower() not in title_str.lower():
            title_str = f"{title_str}: {matcher_name}"
    if safe_extracted and rule_id == "ssh-auth-methods":
        meta["extracted_results"] = safe_extracted
    return {
        "source_tool": "nuclei",
        "category": "dast",
        "language": None,
        "rule_id": rule_id,
        "title": title_str,
        "location": location,
        "original_severity": str(info.get("severity") or "info"),
        "cwe_list": classification.get("cwe-id") or [],
        "metadata_json": meta,
    }


def _parse_nuclei_stats_obj(obj: dict[str, Any]) -> dict[str, Any]:
    return {
        "percent": _safe_int(obj.get("percent"), 0),
        "errors": _safe_int(obj.get("errors"), 0),
        "requests": _safe_int(obj.get("requests"), 0),
        "total": _safe_int(obj.get("total"), 0),
        "rps": _safe_int(obj.get("rps"), 0),
        "matched": _safe_int(obj.get("matched"), 0),
        "duration": str(obj.get("duration") or ""),
    }


def _run_nuclei_pass(
    *,
    name: str,
    list_file: Path,
    out_file: Path,
    extra_args: list[str],
    timeout_s: int,
    on_finding: Callable[[dict[str, Any]], None] | None = None,
    on_progress: Callable[[dict[str, Any]], None] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any], list[dict[str, Any]]]:
    warnings: list[dict[str, Any]] = []
    collected: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str]] = set()
    stats: dict[str, Any] = {}
    out_offset = 0
    out_buf = b""

    def _consume_finding_obj(obj: dict[str, Any]) -> None:
        finding = _parse_nuclei_finding(obj)
        _meta = finding["metadata_json"]
        _status = _meta.get("http_status")
        if (
            finding["rule_id"] == "http-missing-security-headers"
            and isinstance(_status, int)
            and _status >= 400
            and str(_meta.get("matched_path") or "/") not in ("", "/")
        ):
            return
        key = (finding["rule_id"], finding["location"], str(_meta.get("matcher") or ""))
        if key in seen_keys:
            return
        seen_keys.add(key)
        collected.append(finding)
        if on_finding:
            on_finding(finding)

    def _handle_json_line(line: str) -> None:
        nonlocal stats
        s = line.strip()
        if not (s.startswith("{") and s.endswith("}")):
            return
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            return
        if not isinstance(obj, dict):
            return
        if isinstance(obj.get("template-id"), str) and obj.get("template-id"):
            _consume_finding_obj(obj)
        elif "percent" in obj and ("errors" in obj or "total" in obj or "requests" in obj):
            stats = _parse_nuclei_stats_obj(obj)
            if on_progress:
                on_progress(stats)

    def _tail_out_file() -> None:
        nonlocal out_offset, out_buf
        if not out_file.is_file():
            return
        try:
            with out_file.open("rb") as fh:
                fh.seek(out_offset)
                chunk = fh.read()
        except OSError:
            return
        if not chunk:
            return
        out_offset += len(chunk)
        out_buf += chunk
        while b"\n" in out_buf:
            raw_line, out_buf = out_buf.split(b"\n", 1)
            _handle_json_line(raw_line.decode("utf-8", errors="ignore"))

    cmd = [
        "nuclei",
        "-l", str(list_file),
        "-duc",
        *extra_args,
        "-stats", "-stats-interval", "3", "-stats-json",
        "-jsonl", "-o", str(out_file),
    ]
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            shell=False,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
    except OSError as exc:
        return [], {}, [{"stage": f"nuclei_{name}", "type": "exec_error", "message": str(exc)}]

    q: queue.Queue[str | None] = queue.Queue()

    def _reader() -> None:
        try:
            if proc.stdout is not None:
                for raw in proc.stdout:
                    q.put(raw)
        finally:
            q.put(None)

    reader_thread = threading.Thread(target=_reader, daemon=True)
    reader_thread.start()

    deadline = time.monotonic() + timeout_s
    eof = False
    timed_out = False
    exit_code: int | None = None

    while True:
        try:
            item = q.get(timeout=0.35)
            if item is None:
                eof = True
            else:
                _handle_json_line(item)
        except queue.Empty:
            pass

        _tail_out_file()

        exit_code = proc.poll()
        if eof and exit_code is not None:
            break

        if time.monotonic() >= deadline:
            timed_out = True
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
            except OSError:
                pass
            break

    if proc.stdout is not None:
        try:
            proc.stdout.close()
        except OSError:
            pass
    reader_thread.join(timeout=2.0)

    # قراءة أي سطور متبقية كُتبت لحظة الإغلاق
    _tail_out_file()
    if out_buf.strip():
        _handle_json_line(out_buf.decode("utf-8", errors="ignore"))

    if timed_out:
        stats["timed_out"] = True
        warnings.append({"stage": f"nuclei_{name}", "type": "timeout", "message": f"Nuclei {name} exceeded {timeout_s}s", "stats": dict(stats)})
    elif exit_code == 0 and stats.get("total", 0) > 0 and stats.get("requests", 0) >= stats["total"]:
        stats["percent"] = 100

    if stats and (stats.get("total", 0) > 0 or stats.get("requests", 0) > 0):
        pct = _safe_int(stats.get("percent"), 0)
        errs = _safe_int(stats.get("errors"), 0)
        reqs = max(_safe_int(stats.get("requests"), 0), 1)
        if not timed_out and pct < 90:
            warnings.append({"stage": f"nuclei_{name}", "type": "circuit_breaker_incomplete", "message": f"Completed only {pct}%", "stats": dict(stats)})
        if errs > 0 and (errs / reqs) > 0.25:
            warnings.append({"stage": f"nuclei_{name}", "type": "circuit_breaker_high_errors", "message": f"Error rate exceeded 25% ({errs}/{reqs})", "stats": dict(stats)})

    return collected, stats, warnings


def run_dast(
    target_url: str,
    *,
    enable_zap: bool = False,
    scan_id: str = "",
    on_target_info: Callable[[bool], None] | None = None,
    on_finding: Callable[[dict[str, Any]], None] | None = None,
    on_tool_done: Callable[[str], None] | None = None,
    on_progress: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    allow_private = os.getenv("ALLOW_PRIVATE_TARGETS", "false").lower() == "true"
    findings: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    tools_executed: list[str] = []

    reachable, status_code, target_is_local_http, preflight_err = _preflight_check(target_url, allow_private)
    if on_target_info:
        on_target_info(target_is_local_http)

    stats: dict[str, Any] = {
        "preflight_status_code": status_code,
        "target_is_local_http": target_is_local_http,
    }
    if not reachable:
        return {
            "reachable": False,
            "target_is_local_http": target_is_local_http,
            "findings": [],
            "warnings": [{"stage": "preflight", "type": "target_unreachable", "message": preflight_err or "unreachable"}],
            "tools_executed": [],
            "stats": stats,
            "error_message": preflight_err,
        }

    # ضبط أهدأ لتفادي إغراق خوادم Next.js أو اتصالات LAN/Tailscale وانهيار الفحص مبكراً
    if target_is_local_http:
        rl, conc, mhe, req_timeout = 20, 5, 150, 8
    else:
        rl, conc, mhe, req_timeout = 10, 5, 80, 8

    # ????? Docker Desktop (host.docker.internal) ???? ???????? TCP ????? ?????? ???? Nuclei ?????? ??? -mhe 150
    target_host = (urlparse(target_url).hostname or "").lower()
    is_host_gw = target_is_local_http and target_host in {"host.docker.internal", "192.168.65.254"}
    if is_host_gw:
        try:
            rl = max(1, int(os.getenv("NUCLEI_LOCAL_RL", "50").strip() or "50"))
        except ValueError:
            rl = 50
        try:
            conc = max(1, int(os.getenv("NUCLEI_LOCAL_CONC", "10").strip() or "10"))
        except ValueError:
            conc = 10
    mhe_args = ["-nmhe"] if is_host_gw else ["-mhe", str(mhe)]
    dast_mhe_args = ["-nmhe"] if is_host_gw else ["-mhe", "15"]

    with tempfile.TemporaryDirectory(prefix="ironguard_dast_") as tmp:
        tmp_dir = Path(tmp)
        raw_urls_file = tmp_dir / "urls.txt"
        root_url_file = tmp_dir / "root_url.txt"
        clean_urls_file = tmp_dir / "clean_urls.txt"
        header_urls_file = tmp_dir / "header_urls.txt"
        param_urls_file = tmp_dir / "param_urls.txt"

        discovered: list[str] = [target_url]
        if shutil.which("katana"):
            if on_progress:
                on_progress({"stage": "katana", "stage_label": "الزحف واكتشاف الروابط (Katana)", "dast_percent": 0, "force": True})
            tools_executed.append("katana")
            try:
                subprocess.run(
                    ["katana", "-u", target_url, "-jc", "-duf", "-d", "2", "-fs", "fqdn", "-ct", "1m", "-rl", str(rl), "-c", str(conc), "-silent", "-o", str(raw_urls_file)],
                    capture_output=True, text=True, shell=False, timeout=90, encoding="utf-8", errors="replace",
                )
                if raw_urls_file.is_file():
                    discovered.extend(raw_urls_file.read_text(encoding="utf-8", errors="ignore").splitlines())
            except subprocess.TimeoutExpired:
                warnings.append({"stage": "katana", "type": "timeout", "message": "Katana exceeded 90s; using partial URL list"})
                if raw_urls_file.is_file():
                    discovered.extend(raw_urls_file.read_text(encoding="utf-8", errors="ignore").splitlines())
            if on_tool_done:
                on_tool_done("katana")
        else:
            warnings.append({"stage": "katana", "type": "missing_tool", "message": "katana binary not found"})

        clean_urls, param_urls, skipped = _filter_urls(discovered, target_url)
        header_urls = _select_header_urls(clean_urls, target_url, limit=12)
        root_url_file.write_text(target_url, encoding="utf-8")
        clean_urls_file.write_text("\n".join(clean_urls), encoding="utf-8")
        header_urls_file.write_text("\n".join(header_urls), encoding="utf-8")
        param_urls_file.write_text("\n".join(param_urls), encoding="utf-8")
        stats.update({
            "urls_discovered": len(set(discovered)),
            "urls_clean": len(clean_urls),
            "urls_header_checked": len(header_urls),
            "urls_param": len(param_urls),
            "skipped_sensitive_count": len(skipped),
            "skipped_sensitive_sample": skipped[:20],
        })

        if shutil.which("nuclei"):
            tools_executed.append("nuclei")
            w_headers = (0, 35) if param_urls else (0, 45)
            w_root = (35, 75) if param_urls else (45, 100)
            w_dast = (75, 100)

            def _make_progress_cb(label: str, start_p: int, end_p: int) -> Callable[[dict[str, Any]], None]:
                def _cb(st: dict[str, Any]) -> None:
                    if not on_progress:
                        return
                    raw_pct = max(0, min(100, _safe_int(st.get("percent"), 0)))
                    req_n = _safe_int(st.get("requests"), 0)
                    tot_n = _safe_int(st.get("total"), 0)
                    local_pct = min(raw_pct, 95) if (tot_n > 0 and req_n > tot_n) else raw_pct
                    overall = round(start_p + (end_p - start_p) * (local_pct / 100.0))
                    scaled = (5 + round(overall * 0.40)) if enable_zap else overall
                    on_progress({
                        "stage": "nuclei",
                        "stage_label": label,
                        "dast_percent": scaled,
                        "requests": st.get("requests"),
                        "total_requests": st.get("total"),
                        "rps": st.get("rps"),
                        "errors": st.get("errors"),
                    })
                return _cb

            base_etags = "wordpress,wp-plugin,joomla,drupal,magento,dos,intrusive,bruteforce,fuzz"

            if on_progress:
                on_progress({"stage": "nuclei", "stage_label": f"Nuclei — الترويسات والإعدادات ({len(header_urls)} رابطاً ممثلاً)", "dast_percent": w_headers[0], "force": True})
            f1, s1, w1 = _run_nuclei_pass(
                name="web_headers",
                list_file=header_urls_file,
                out_file=tmp_dir / "web_headers.jsonl",
                extra_args=[
                    "-pt", "http",
                    "-tags", "headers,cors,csp,redirect",
                    "-etags", base_etags,
                    "-ni", "-rl", str(rl), "-c", str(conc), "-pc", str(conc), *mhe_args, "-timeout", str(req_timeout), "-retries", "0",
                ],
                timeout_s=240,
                on_finding=on_finding,
                on_progress=_make_progress_cb("Nuclei (headers/cors/csp)", w_headers[0], w_headers[1]),
            )
            findings.extend(f1)
            warnings.extend(w1)
            stats["nuclei_web_headers"] = s1

            if on_progress:
                on_progress({"stage": "nuclei", "stage_label": "Nuclei — فحص الجذر العميق (misconfig/exposure/panel)", "dast_percent": w_root[0], "force": True})
            f2, s2, w2 = _run_nuclei_pass(
                name="root_exposure",
                list_file=root_url_file,
                out_file=tmp_dir / "root_exposure.jsonl",
                extra_args=[
                    "-pt", "http",
                    "-tags", "misconfig,exposure,panel,login",
                    "-etags", f"{base_etags},cve",
                    "-eid", "akamai-s3-cache-poisoning",
                    "-ni", "-rl", str(rl), "-c", str(conc), "-pc", str(conc), *mhe_args, "-timeout", str(req_timeout), "-retries", "0",
                ],
                timeout_s=420,
                on_finding=on_finding,
                on_progress=_make_progress_cb("Nuclei (root exposure)", w_root[0], w_root[1]),
            )
            findings.extend(f2)
            warnings.extend(w2)
            stats["nuclei_root_exposure"] = s2

            # إحصائية مجمّعة متوافقة مع قراءة نسبة الكشف في الواجهة
            total_reqs = _safe_int(s1.get("requests")) + _safe_int(s2.get("requests"))
            total_planned = _safe_int(s1.get("total")) + _safe_int(s2.get("total"))
            total_errs = _safe_int(s1.get("errors")) + _safe_int(s2.get("errors"))
            total_matched = _safe_int(s1.get("matched")) + _safe_int(s2.get("matched"))
            combined_pct = (
                min(100, round((total_reqs / total_planned) * 100))
                if total_planned > 0
                else min(_safe_int(s1.get("percent")), _safe_int(s2.get("percent")))
            )
            combined_web: dict[str, Any] = {
                "percent": combined_pct,
                "requests": total_reqs,
                "total": total_planned,
                "errors": total_errs,
                "matched": total_matched,
            }
            if s1.get("timed_out") or s2.get("timed_out"):
                combined_web["timed_out"] = True
            stats["nuclei_web_check"] = combined_web

            if param_urls:
                if is_host_gw:
                    try:
                        dast_rl = max(1, int(os.getenv("NUCLEI_LOCAL_DAST_RL", "20").strip() or "20"))
                    except ValueError:
                        dast_rl = 20
                    try:
                        dast_conc = max(1, int(os.getenv("NUCLEI_LOCAL_DAST_CONC", "6").strip() or "6"))
                    except ValueError:
                        dast_conc = 6
                else:
                    dast_rl, dast_conc = 5, 3
                if on_progress:
                    on_progress({"stage": "nuclei", "stage_label": f"Nuclei — فحص المعاملات DAST ({len(param_urls)} رابطاً)", "dast_percent": w_dast[0], "force": True})
                f3, s3, w3 = _run_nuclei_pass(
                    name="dast_params",
                    list_file=param_urls_file,
                    out_file=tmp_dir / "dast_scan.jsonl",
                    extra_args=["-dast", "-rl", str(dast_rl), "-c", str(dast_conc), "-pc", str(dast_conc), *dast_mhe_args, "-timeout", str(req_timeout), "-retries", "0"],
                    timeout_s=300,
                    on_finding=on_finding,
                    on_progress=_make_progress_cb("Nuclei (dast params)", w_dast[0], w_dast[1]),
                )
                findings.extend(f3)
                warnings.extend(w3)
                if "percent" in s3:
                    raw_s3_pct = max(0, min(100, _safe_int(s3.get("percent"), 0)))
                    s3["percent"] = min(raw_s3_pct, 95) if s3.get("timed_out") else raw_s3_pct
                stats["nuclei_dast_params"] = s3

            if on_tool_done:
                on_tool_done("nuclei")
            if on_progress:
                final_dast_pct = combined_pct if not param_urls else round(
                    (combined_pct * 0.75) + (max(0, min(100, _safe_int(stats.get("nuclei_dast_params", {}).get("percent"), 0))) * 0.25)
                )
                on_progress({
                    "stage": "nuclei",
                    "stage_label": "انتهى الفحص الديناميكي (Nuclei)",
                    "dast_percent": (45 if enable_zap else final_dast_pct),
                    "requests": total_reqs + _safe_int(stats.get("nuclei_dast_params", {}).get("requests")),
                    "total_requests": total_planned + _safe_int(stats.get("nuclei_dast_params", {}).get("total")),
                    "errors": total_errs + _safe_int(stats.get("nuclei_dast_params", {}).get("errors")),
                    "force": True,
                })
        else:
            warnings.append({"stage": "nuclei", "type": "missing_tool", "message": "nuclei binary not found"})

        if enable_zap:
            from zap_runner import run_zap_scan

            def _zap_progress(zp: dict[str, Any]) -> None:
                if not on_progress:
                    return
                zp_pct = max(0, min(100, _safe_int(zp.get("zap_percent"), 0)))
                on_progress({
                    "stage": "zap",
                    "stage_label": zp.get("stage_label") or "ZAP — فحص عميق",
                    "dast_percent": 45 + round(zp_pct * 0.55),
                    "force": bool(zp.get("force")),
                    "clear_nuclei_stats": True,
                })

            zap_res = run_zap_scan(
                target_url,
                scan_id=scan_id,
                discovered_urls=clean_urls,
                nuclei_findings=findings,
                allow_private=allow_private,
                validate_url=_resolve_and_validate_url,
                on_finding=on_finding,
                on_tool_done=on_tool_done,
                on_progress=_zap_progress,
            )
            findings.extend(zap_res.get("findings") or [])
            warnings.extend(zap_res.get("warnings") or [])
            for t in (zap_res.get("tools_executed") or []):
                if t not in tools_executed:
                    tools_executed.append(t)
            stats["zap"] = zap_res.get("stats") or {}

    return {
        "reachable": True,
        "target_is_local_http": target_is_local_http,
        "findings": findings,
        "warnings": warnings,
        "tools_executed": tools_executed,
        "stats": stats,
        "error_message": None,
    }