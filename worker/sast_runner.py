from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from detector import EXCLUDE_DIRS, EXT_TO_LANG, build_semgrep_exclude_args

ELECTRON_HINTS = (
    ("nodeIntegration", re.compile(r"nodeIntegration\s*:\s*true", re.IGNORECASE), "CWE-94", "high", "Electron nodeIntegration enabled"),
    ("contextIsolation", re.compile(r"contextIsolation\s*:\s*false", re.IGNORECASE), "CWE-94", "high", "Electron contextIsolation disabled"),
    ("webSecurity", re.compile(r"webSecurity\s*:\s*false", re.IGNORECASE), "CWE-295", "medium", "Electron webSecurity disabled"),
)
NEXT_HINTS = (
    ("unsafe-eval", re.compile(r"unsafe-eval", re.IGNORECASE), "CWE-79", "medium", "CSP allows unsafe-eval in Next.js config"),
    ("wildcard-remote-pattern", re.compile(r"hostname\s*:\s*['\"]\*['\"]", re.IGNORECASE), "CWE-918", "low", "Wildcard remotePatterns hostname in Next.js config"),
    ("microphone-self", re.compile(r"microphone\s*=\s*\(\s*self\s*\)", re.IGNORECASE), "CWE-276", "low", "Permissions-Policy enables microphone=(self)"),
)


def _rel(path_str: str, repo_root: Path) -> str:
    try:
        return Path(path_str).resolve().relative_to(repo_root.resolve()).as_posix()
    except (ValueError, OSError):
        return path_str.replace("\\", "/")


def _lang_from_path(path_str: str) -> str | None:
    ext = Path(path_str).suffix.lower()
    return EXT_TO_LANG.get(ext)


def _run_semgrep(repo_root: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    warnings: list[dict[str, Any]] = []
    if not shutil.which("semgrep"):
        return [], [{"stage": "semgrep", "type": "missing_tool", "message": "semgrep binary not found"}], {}

    mode = os.getenv("SEMGREP_MODE", "auto").strip().lower()
    rules_dir = Path(os.getenv("SEMGREP_RULES_DIR", "/opt/semgrep-rules"))
    full_rules_dir = rules_dir / "full"
    repo_rules_dir = full_rules_dir if (full_rules_dir.is_dir() and any(full_rules_dir.iterdir())) else rules_dir
    has_local_rules = repo_rules_dir.is_dir() and any(repo_rules_dir.iterdir())

    if mode == "local" and has_local_rules:
        config_args = ["--metrics", "off", "--config", str(repo_rules_dir)]
    elif mode == "local":
        warnings.append({"stage": "semgrep", "type": "local_rules_empty", "message": "SEMGREP_RULES_DIR empty; falling back to registry packs"})
        mode = "registry"
        config_args = ["--metrics", "off", "--config", "p/default", "--config", "p/owasp-top-ten", "--config", "p/secrets"]
    elif mode == "registry":
        config_args = ["--metrics", "off", "--config", "p/default", "--config", "p/owasp-top-ten", "--config", "p/secrets"]
    else:
        mode = "auto"
        config_args = ["--config", "auto"]

    excludes = build_semgrep_exclude_args()
    stats: dict[str, Any] = {"mode": mode}

    with tempfile.TemporaryDirectory(prefix="ironguard_semgrep_") as tmp:
        out_file = Path(tmp) / "semgrep.json"
        cmd = [
            "semgrep", "scan", "--json", "--quiet",
            "--max-target-bytes", "1000000", "--timeout", "10", "--timeout-threshold", "3",
            *excludes, *config_args, "--output", str(out_file), str(repo_root),
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, shell=False, timeout=420, encoding="utf-8", errors="replace")
        except subprocess.TimeoutExpired:
            return [], [{"stage": "semgrep", "type": "timeout", "message": "Semgrep exceeded 420s"}], stats

        if not out_file.is_file() or out_file.stat().st_size == 0:
            # محاولة احتياطية بقواعد محلية إن فشل auto (مثل غياب الإنترنت)
            if mode == "auto" and has_local_rules:
                warnings.append({"stage": "semgrep", "type": "auto_fallback_local", "message": "Semgrep auto failed; retried with local rules"})
                return _run_semgrep_with_args(repo_root, excludes, ["--metrics", "off", "--config", str(repo_rules_dir)], out_file, warnings, {"mode": "local_fallback"})
            err_tail = (proc.stderr or "")[:300]
            warnings.append({"stage": "semgrep", "type": "no_output", "message": f"Semgrep returned exit {proc.returncode}: {err_tail}"})
            return [], warnings, stats

        try:
            data = json.loads(out_file.read_text(encoding="utf-8", errors="ignore"))
        except json.JSONDecodeError:
            return [], [{"stage": "semgrep", "type": "invalid_json", "message": "Failed to parse Semgrep JSON"}], stats
        finally:
            try:
                out_file.unlink(missing_ok=True)
            except OSError:
                pass

    return _parse_semgrep_data(data, repo_root, warnings, stats)


def _run_semgrep_with_args(
    repo_root: Path,
    excludes: list[str],
    config_args: list[str],
    out_file: Path,
    warnings: list[dict[str, Any]],
    stats: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    cmd = ["semgrep", "scan", "--json", "--quiet", "--max-target-bytes", "1000000", "--timeout", "10", *excludes, *config_args, "--output", str(out_file), str(repo_root)]
    try:
        subprocess.run(cmd, capture_output=True, text=True, shell=False, timeout=420, encoding="utf-8", errors="replace")
        if not out_file.is_file():
            return [], warnings + [{"stage": "semgrep", "type": "fallback_failed", "message": "Local rules fallback produced no output"}], stats
        data = json.loads(out_file.read_text(encoding="utf-8", errors="ignore"))
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
        return [], warnings + [{"stage": "semgrep", "type": "fallback_error", "message": str(exc)}], stats
    return _parse_semgrep_data(data, repo_root, warnings, stats)


def _parse_semgrep_data(
    data: dict[str, Any],
    repo_root: Path,
    warnings: list[dict[str, Any]],
    stats: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for err in data.get("errors") or []:
        raw_err_type = err.get("type")
        if isinstance(raw_err_type, list) and raw_err_type:
            err_type = str(raw_err_type[0])
        elif isinstance(raw_err_type, dict):
            err_type = str(raw_err_type.get("type") or "SemgrepError")
        else:
            err_type = str(raw_err_type or "")
        if any(k in err_type for k in ("PartialParsing", "SyntaxError", "Timeout", "LexicalError", "OutOfMemory")):
            p = _rel(str(err.get("path") or ""), repo_root)
            warnings.append(
                {
                    "stage": "semgrep",
                    "type": err_type,
                    "path": p,
                    "language": _lang_from_path(p),
                    "message": str(err.get("message") or "")[:200],
                }
            )

    for item in data.get("results") or []:
        extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
        # يُتجاهل extra["lines"] نهائياً لمنع تخزين أو تسريب أي كود أو سر
        meta = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        rule_id = str(item.get("check_id") or "semgrep-rule")
        rel_path = _rel(str(item.get("path") or ""), repo_root)
        line = item.get("start", {}).get("line") if isinstance(item.get("start"), dict) else None
        location = f"{rel_path}:{line}" if line else rel_path
        cwes = meta.get("cwe") or []
        cat = "secrets" if ("secret" in rule_id.lower() or "CWE-798" in str(cwes)) else "sast"
        findings.append(
            {
                "source_tool": "semgrep",
                "category": cat,
                "language": _lang_from_path(rel_path),
                "rule_id": rule_id,
                "title": str(extra.get("message") or rule_id)[:250],
                "location": location,
                "original_severity": str(extra.get("severity") or "warning"),
                "cwe_list": cwes,
                "metadata_json": {
                    "owasp": meta.get("owasp"),
                    "confidence": meta.get("confidence"),
                    "category": meta.get("category"),
                    "impact": meta.get("impact"),
                    "likelihood": meta.get("likelihood"),
                    "technology": meta.get("technology"),
                },
            }
        )

    stats["findings_count"] = len(findings)
    stats["errors_count"] = len(data.get("errors") or [])
    return findings, warnings, stats


def _find_manifests(repo_root: Path, filename: str, limit: int = 5) -> list[Path]:
    found: list[Path] = []
    exclude_set = set(EXCLUDE_DIRS)
    for dirpath, dirnames, filenames in os.walk(repo_root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in exclude_set and not (Path(dirpath) / d).is_symlink()]
        if filename in filenames:
            found.append(Path(dirpath) / filename)
            if len(found) >= limit:
                break
    return found


def _run_npm_audit(repo_root: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if not shutil.which("npm"):
        return [], []
    lockfiles = _find_manifests(repo_root, "package-lock.json", limit=4)
    findings: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []

    for lock in lockfiles:
        pkg = lock.parent / "package.json"
        if not pkg.is_file():
            continue
        rel_dir = _rel(str(lock.parent), repo_root)
        with tempfile.TemporaryDirectory(prefix="ironguard_npm_") as tmp:
            shutil.copy2(pkg, Path(tmp) / "package.json")
            shutil.copy2(lock, Path(tmp) / "package-lock.json")
            try:
                proc = subprocess.run(
                    ["npm", "audit", "--omit=dev", "--json"],
                    cwd=tmp, capture_output=True, text=True, shell=False, timeout=90, encoding="utf-8", errors="replace",
                )
                data = json.loads(proc.stdout or "{}")
            except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
                warnings.append({"stage": "npm_audit", "path": rel_dir, "type": "audit_error", "message": str(exc)[:180]})
                continue

        vulns = data.get("vulnerabilities")
        if not isinstance(vulns, dict):
            continue
        for pkg_name, v in vulns.items():
            if not isinstance(v, dict):
                continue
            fix_av = v.get("fixAvailable")
            is_major = bool(isinstance(fix_av, dict) and fix_av.get("isSemVerMajor"))
            fix_flag = bool(fix_av)
            is_direct = bool(v.get("isDirect"))
            if isinstance(fix_av, dict) and fix_av.get("name"):
                _fv = fix_av.get("version")
                fixed_ref = str(fix_av["name"]) + (f"@{_fv}" if _fv else "")
            elif fix_av is True:
                fixed_ref = "available"
            else:
                fixed_ref = None
            findings.append(
                {
                    "source_tool": "npm_audit",
                    "category": "sca",
                    "language": "javascript",
                    "rule_id": f"npm:{pkg_name}",
                    "title": f"Vulnerable npm package: {pkg_name} ({v.get('range', '*')})",
                    "location": f"{rel_dir}/package-lock.json#{pkg_name}".lstrip("/"),
                    "original_severity": str(v.get("severity") or "low"),
                    "cwe_list": ["CWE-1035"],
                    "metadata_json": {"package": pkg_name, "range": v.get("range"), "fix_available": fix_flag, "major_bump": is_major, "is_direct": is_direct, "fixed": fixed_ref},
                }
            )
    return findings, warnings


def _pip_audit_timeout() -> int:
    raw = os.getenv("PIP_AUDIT_TIMEOUT_SEC", "240").strip()
    try:
        val = int(raw)
        return val if val >= 60 else 240
    except ValueError:
        return 240

def _run_pip_audit(repo_root: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if not shutil.which("pip-audit"):
        return [], []
    req_files = _find_manifests(repo_root, "requirements.txt", limit=4)
    findings: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    for req in req_files:
        rel_req = _rel(str(req), repo_root)
        try:
            proc = subprocess.run(
                ["pip-audit", "-r", str(req), "-f", "json"],
                capture_output=True, text=True, shell=False, timeout=_pip_audit_timeout(), encoding="utf-8", errors="replace",
            )
            data = json.loads(proc.stdout or "{}")
        except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
            warnings.append({"stage": "pip_audit", "path": rel_req, "type": "audit_error", "message": str(exc)[:180]})
            continue
        deps = data.get("dependencies") if isinstance(data, dict) else []
        for dep in deps or []:
            if not isinstance(dep, dict):
                continue
            for vuln in dep.get("vulns") or []:
                vid = str(vuln.get("id") or "pip-vuln")
                pkg_name = str(dep.get("name") or "unknown")
                findings.append(
                    {
                        "source_tool": "pip_audit",
                        "category": "sca",
                        "language": "python",
                        "rule_id": vid,
                        "title": f"Vulnerable Python package: {pkg_name}=={dep.get('version', '?')} ({vid})",
                        "location": f"{rel_req}#{pkg_name}",
                        "original_severity": "high",
                        "cwe_list": ["CWE-1035"],
                        "metadata_json": {"package": pkg_name, "version": dep.get("version"), "fix_versions": vuln.get("fix_versions", [])},
                    }
                )
    return findings, warnings


def _run_bandit(repo_root: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if not shutil.which("bandit"):
        return [], []
    exclude_csv = ",".join(str(repo_root / d) for d in EXCLUDE_DIRS)
    try:
        proc = subprocess.run(
            ["bandit", "-r", str(repo_root), "-f", "json", "-q", "-x", exclude_csv],
            capture_output=True, text=True, shell=False, timeout=120, encoding="utf-8", errors="replace",
        )
        data = json.loads(proc.stdout or "{}")
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
        return [], [{"stage": "bandit", "type": "exec_error", "message": str(exc)[:180]}]

    findings: list[dict[str, Any]] = []
    for res in data.get("results") or []:
        rel_p = _rel(str(res.get("filename") or ""), repo_root)
        line = res.get("line_number")
        cwe_obj = res.get("issue_cwe") if isinstance(res.get("issue_cwe"), dict) else {}
        cwes = [f"CWE-{cwe_obj['id']}"] if cwe_obj.get("id") else []
        findings.append(
            {
                "source_tool": "bandit",
                "category": "sast",
                "language": "python",
                "rule_id": str(res.get("test_id") or "bandit"),
                "title": str(res.get("issue_text") or "Bandit issue")[:250],
                "location": f"{rel_p}:{line}" if line else rel_p,
                "original_severity": str(res.get("issue_severity") or "medium"),
                "cwe_list": cwes,
                "metadata_json": {"confidence": res.get("issue_confidence"), "test_name": res.get("test_name")},
            }
        )
    return findings, []


def _run_optional_trivy(repo_root: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if not shutil.which("trivy"):
        return [], []
    with tempfile.TemporaryDirectory(prefix="ironguard_trivy_") as tmp:
        out_f = Path(tmp) / "trivy.json"
        cmd = ["trivy", "fs", "--format", "json", "--scanners", "vuln,misconfig", "--quiet", "--output", str(out_f), str(repo_root)]
        try:
            subprocess.run(cmd, capture_output=True, text=True, shell=False, timeout=240)
            if not out_f.is_file():
                return [], []
            data = json.loads(out_f.read_text(encoding="utf-8", errors="ignore"))
        except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
            return [], [{"stage": "trivy", "type": "exec_error", "message": str(exc)[:180]}]
    findings: list[dict[str, Any]] = []
    for block in data.get("Results") or []:
        target = str(block.get("Target") or "")
        for v in block.get("Vulnerabilities") or []:
            findings.append(
                {
                    "source_tool": "trivy",
                    "category": "sca",
                    "language": None,
                    "rule_id": str(v.get("VulnerabilityID") or "trivy-vuln"),
                    "title": str(v.get("Title") or v.get("PkgName") or "Dependency vulnerability")[:250],
                    "location": f"{target}#{v.get('PkgName', '')}",
                    "original_severity": str(v.get("Severity") or "medium"),
                    "cwe_list": v.get("CweIDs") or ["CWE-1035"],
                    "metadata_json": {"package": v.get("PkgName"), "installed": v.get("InstalledVersion"), "fixed": v.get("FixedVersion")},
                }
            )
    return findings, []


def _run_optional_gitleaks(repo_root: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if not shutil.which("gitleaks"):
        return [], []
    with tempfile.TemporaryDirectory(prefix="ironguard_gl_") as tmp:
        out_f = Path(tmp) / "gitleaks.json"
        cmd = ["gitleaks", "detect", "--source", str(repo_root), "--report-format", "json", "--report-path", str(out_f), "--no-banner", "--exit-code", "0"]
        try:
            subprocess.run(cmd, capture_output=True, text=True, shell=False, timeout=120)
            if not out_f.is_file():
                return [], []
            items = json.loads(out_f.read_text(encoding="utf-8", errors="ignore"))
        except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
            return [], [{"stage": "gitleaks", "type": "exec_error", "message": str(exc)[:180]}]
    findings: list[dict[str, Any]] = []
    for it in items if isinstance(items, list) else []:
        rel_f = _rel(str(it.get("File") or ""), repo_root)
        line = it.get("StartLine")
        findings.append(
            {
                "source_tool": "gitleaks",
                "category": "secrets",
                "language": _lang_from_path(rel_f),
                "rule_id": str(it.get("RuleID") or "gitleaks-secret"),
                "title": f"Potential secret detected ({it.get('Description') or it.get('RuleID')})"[:250],
                "location": f"{rel_f}:{line}" if line else rel_f,
                "original_severity": "high",
                "cwe_list": ["CWE-798"],
                "metadata_json": {"commit_prefix": str(it.get("Commit") or "")[:8]},
            }
        )
    return findings, []


def _scan_static_hints(repo_root: Path, context: dict[str, Any]) -> list[dict[str, Any]]:
    hints: list[dict[str, Any]] = []
    exclude_set = set(EXCLUDE_DIRS)
    frameworks = set(context.get("detected_frameworks") or [])

    for dirpath, dirnames, filenames in os.walk(repo_root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in exclude_set and not (Path(dirpath) / d).is_symlink()]
        for fname in filenames:
            p = Path(dirpath) / fname
            if p.is_symlink():
                continue
            try:
                if p.stat().st_size > 262_144:
                    continue
            except OSError:
                continue
            lower = fname.lower()
            rel_p = _rel(str(p), repo_root)

            if context.get("has_nextjs") and lower.startswith("next.config."):
                txt = p.read_text(encoding="utf-8", errors="ignore")
                for rid, pat, cwe, sev, title in NEXT_HINTS:
                    mic_val = context.get("uses_microphone")
                    if rid == "microphone-self" and (mic_val is True or str(mic_val).lower() == "true"):
                        continue
                    if pat.search(txt):
                        hints.append({"source_tool": "static_hint", "category": "config", "language": "javascript", "rule_id": f"next:{rid}", "title": title, "location": rel_p, "original_severity": sev, "cwe_list": [cwe], "metadata_json": {"framework": "nextjs"}})

            if lower == "androidmanifest.xml":
                txt = p.read_text(encoding="utf-8", errors="ignore")
                if re.search(r'usesCleartextTraffic\s*=\s*"true"', txt, re.IGNORECASE):
                    hints.append({"source_tool": "static_hint", "category": "config", "language": "xml", "rule_id": "android:cleartext-traffic", "title": "Android allows unencrypted HTTP traffic", "location": rel_p, "original_severity": "medium", "cwe_list": ["CWE-319"], "metadata_json": {"platform": "android"}})
                if re.search(r'debuggable\s*=\s*"true"', txt, re.IGNORECASE):
                    hints.append({"source_tool": "static_hint", "category": "config", "language": "xml", "rule_id": "android:debuggable", "title": "Android debuggable flag enabled", "location": rel_p, "original_severity": "high", "cwe_list": ["CWE-489"], "metadata_json": {"platform": "android"}})

            if lower == "info.plist" and "ios" in frameworks:
                txt = p.read_text(encoding="utf-8", errors="ignore")
                if "NSAllowsArbitraryLoads" in txt and "<true/>" in txt:
                    hints.append({"source_tool": "static_hint", "category": "config", "language": "xml", "rule_id": "ios:ats-arbitrary-loads", "title": "iOS App Transport Security allows arbitrary HTTP loads", "location": rel_p, "original_severity": "medium", "cwe_list": ["CWE-319"], "metadata_json": {"platform": "ios"}})

            if "electron" in frameworks and p.suffix.lower() in (".js", ".ts", ".mjs", ".cjs"):
                txt = p.read_text(encoding="utf-8", errors="ignore")
                for rid, pat, cwe, sev, title in ELECTRON_HINTS:
                    if pat.search(txt):
                        hints.append({"source_tool": "static_hint", "category": "config", "language": _lang_from_path(rel_p), "rule_id": f"electron:{rid}", "title": title, "location": rel_p, "original_severity": sev, "cwe_list": [cwe], "metadata_json": {"platform": "desktop", "framework": "electron"}})

            if lower == "tauri.conf.json":
                txt = p.read_text(encoding="utf-8", errors="ignore")
                if re.search(r'"csp"\s*:\s*null', txt):
                    hints.append({"source_tool": "static_hint", "category": "config", "language": "json", "rule_id": "tauri:csp-null", "title": "Tauri CSP is disabled (null)", "location": rel_p, "original_severity": "medium", "cwe_list": ["CWE-693"], "metadata_json": {"platform": "desktop", "framework": "tauri"}})

    return hints


def run_sast(
    repo_root: Path,
    context: dict[str, Any],
    *,
    on_finding: Callable[[dict[str, Any]], None] | None = None,
    on_tool_done: Callable[[str], None] | None = None,
    on_stage: Callable[[str, int], None] | None = None,
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    tools_executed: list[str] = []
    stats: dict[str, Any] = {}

    def _emit_batch(batch: list[dict[str, Any]]) -> None:
        for f in batch:
            findings.append(f)
            if on_finding:
                on_finding(f)

    def _done(name: str) -> None:
        if name not in tools_executed:
            tools_executed.append(name)
        if on_tool_done:
            on_tool_done(name)

    # 1) الأدوات السريعة أولاً لظهور النتائج منذ الثواني الأولى
    if on_stage:
        on_stage("فحص إعدادات المشروع (static_hint)", 5)
    hf = _scan_static_hints(repo_root, context)
    _emit_batch(hf)
    _done("static_hint")

    if context.get("has_npm_lock"):
        if on_stage:
            on_stage("فحص حزم npm (npm_audit)", 15)
        nf, nw = _run_npm_audit(repo_root)
        _emit_batch(nf)
        warnings.extend(nw)
        if shutil.which("npm"):
            _done("npm_audit")

    if context.get("has_python_reqs"):
        if on_stage:
            on_stage("فحص حزم Python (pip_audit)", 25)
        pf, pw = _run_pip_audit(repo_root)
        _emit_batch(pf)
        warnings.extend(pw)
        if shutil.which("pip-audit"):
            _done("pip_audit")

    if "python" in (context.get("detected_languages") or []):
        if on_stage:
            on_stage("فحص كود Python (bandit)", 35)
        bf, bw = _run_bandit(repo_root)
        _emit_batch(bf)
        warnings.extend(bw)
        if shutil.which("bandit"):
            _done("bandit")

    if shutil.which("gitleaks"):
        if on_stage:
            on_stage("البحث عن الأسرار (gitleaks)", 45)
        gf, gw = _run_optional_gitleaks(repo_root)
        _emit_batch(gf)
        warnings.extend(gw)
        _done("gitleaks")

    if shutil.which("trivy"):
        if on_stage:
            on_stage("فحص التبعيات والحاويات (trivy)", 55)
        tf, tw = _run_optional_trivy(repo_root)
        _emit_batch(tf)
        warnings.extend(tw)
        _done("trivy")

    # 2) Semgrep في النهاية لأنه الأبطأ
    if on_stage:
        on_stage("التحليل الثابت للكود (semgrep)", 65)
    sg_findings, sg_warnings, sg_stats = _run_semgrep(repo_root)
    _emit_batch(sg_findings)
    warnings.extend(sg_warnings)
    stats["semgrep"] = sg_stats
    if shutil.which("semgrep"):
        _done("semgrep")

    binaries = context.get("binary_or_unsupported_artifacts") or []
    if binaries:
        warnings.append(
            {
                "stage": "detector",
                "type": "unsupported_binary_or_language_artifacts",
                "message": f"Found {len(binaries)} compiled/unsupported artifact(s) outside Semgrep scope (e.g. APK/IPA/EXE/Objective-C).",
                "sample": binaries[:10],
            }
        )

    if on_stage:
        on_stage("انتهى التحليل الثابت (SAST)", 100)

    return {"findings": findings, "warnings": warnings, "tools_executed": tools_executed, "stats": stats}
