from __future__ import annotations

import posixpath
import re
from pathlib import PurePosixPath
from typing import Any

# Extensions representing compiled/binary/unsupported artifacts (aligned with detector.py)
BINARY_OR_UNSUPPORTED_EXTS: dict[str, str] = {
    ".apk": "android_package",
    ".aab": "android_bundle",
    ".apks": "android_bundle",
    ".xapk": "android_bundle",
    ".ipa": "ios_package",
    ".dex": "android_bytecode",
    ".exe": "windows_binary",
    ".msi": "windows_installer",
    ".dll": "windows_library",
    ".dmg": "macos_package",
    ".appimage": "linux_package",
    ".so": "native_binary",
    ".dylib": "native_binary",
    ".jar": "java_archive",
    ".class": "java_bytecode",
    ".pyc": "python_bytecode",
    ".pyo": "python_bytecode",
    ".wasm": "wasm_binary",
    ".m": "objective_c_outside_official_semgrep",
    ".mm": "objective_c_outside_official_semgrep",
}

LOCKFILE_TO_MANIFEST: dict[str, str] = {
    "package-lock.json": "package.json",
    "pnpm-lock.yaml": "package.json",
    "yarn.lock": "package.json",
    "poetry.lock": "pyproject.toml",
    "pipfile.lock": "Pipfile",
    "cargo.lock": "Cargo.toml",
    "composer.lock": "composer.json",
    "gemfile.lock": "Gemfile",
    "pubspec.lock": "pubspec.yaml",
    "go.sum": "go.mod",
}

SOURCE_CODE_TOOLS = {"semgrep", "bandit", "static_hint"}
SCA_TOOLS = {"npm_audit", "pip_audit", "trivy", "osv_scanner"}
SECRET_TOOLS = {"gitleaks"}
DAST_ONLY_TOOLS = {"nuclei", "katana"}
SKIP_TRIAGE = {"likely_false_positive", "expected_on_local_http"}

SECRET_CWES = {"CWE-798", "CWE-259", "CWE-321", "CWE-312", "CWE-522", "CWE-540"}
SECRET_RULE_TOKENS = (
    "secret",
    "bcrypt-hash",
    "private-key",
    "api-key",
    "apikey",
    "hardcoded-password",
    "hardcoded-token",
    "jwt-secret",
)
EXTERNAL_SHA_PIN_RULE_TOKENS = (
    "github-actions-mutable-action-tag",
    "unpinned-github-action",
)

SENSITIVE_BASENAME_RE = re.compile(
    r"(?i)^(?:\.env(?:\..+)?|id_rsa.*|id_ed25519.*|id_ecdsa.*|.*\.(?:pem|key|p12|pfx|jks|keystore|kdbx))$"
)
URL_RE = re.compile(r"(?i)^[a-z][a-z0-9+.-]*://")
LINE_RANGE_RE = re.compile(r"^(.*?):(\d+)(?:-(\d+))?$")


def normalize_rel_path(raw: str | None) -> str | None:
    if not raw:
        return None
    s = raw.strip().replace("\\", "/")
    if not s or URL_RE.match(s):
        return None
    # Reject Windows drive letters or absolute Unix paths
    if s.startswith("/") or re.match(r"^[A-Za-z]:/", s):
        return None
    while s.startswith("./"):
        s = s[2:]
    norm = posixpath.normpath(s)
    if norm in ("", ".") or norm.startswith("../") or "/../" in norm or norm == "..":
        return None
    if "\x00" in norm:
        return None
    return norm


def is_sensitive_file(rel_path: str) -> bool:
    name = PurePosixPath(rel_path).name
    if name.lower() in {".env.example", ".env.sample", ".env.template"}:
        return False
    return bool(SENSITIVE_BASENAME_RE.match(name))


def _meta(finding: dict[str, Any]) -> dict[str, Any]:
    m = finding.get("metadata_json")
    if isinstance(m, dict):
        return m
    m = finding.get("metadata")
    if isinstance(m, dict):
        return m
    return {}


def _cwes(finding: dict[str, Any]) -> set[str]:
    raw = finding.get("cwe_list") or []
    out: set[str] = set()
    for item in raw:
        s = str(item).strip().upper()
        if not s:
            continue
        m = re.search(r"CWE-\d+", s)
        out.add(m.group(0) if m else s)
    return out


def parse_location(location: str) -> tuple[str | None, int | None, int | None, str | None]:
    raw = (location or "").strip()
    if not raw or URL_RE.match(raw):
        return None, None, None, None

    pkg_name: str | None = None
    path_part = raw
    if "#" in raw:
        path_part, pkg_name = raw.split("#", 1)
        pkg_name = pkg_name.strip() or None

    start_line: int | None = None
    end_line: int | None = None
    m = LINE_RANGE_RE.match(path_part)
    if m and not re.match(r"^[A-Za-z]:$", m.group(1)):
        path_part = m.group(1)
        start_line = int(m.group(2))
        end_line = int(m.group(3)) if m.group(3) else start_line

    rel = normalize_rel_path(path_part)
    return rel, start_line, end_line, pkg_name


def extract_partial_parse_paths(coverage_warnings: list[dict[str, Any]] | None) -> set[str]:
    out: set[str] = set()
    for w in coverage_warnings or []:
        if not isinstance(w, dict):
            continue
        wtype = str(w.get("type") or "").lower()
        if "partialparsing" in wtype or "partial_parsing" in wtype:
            rel = normalize_rel_path(str(w.get("path") or ""))
            if rel:
                out.add(rel)
    return out


def classify_finding(
    finding: dict[str, Any],
    *,
    partial_parse_paths: set[str] | None = None,
) -> dict[str, Any]:
    tool = str(finding.get("source_tool") or "").strip().lower()
    rule_id = str(finding.get("rule_id") or "").strip()
    rule_lower = rule_id.lower()
    triage = str(finding.get("triage_status") or "").strip().lower()
    location = str(finding.get("location") or "").strip()
    cwes = _cwes(finding)
    meta = _meta(finding)

    rel_path, start_line, end_line, pkg_name = parse_location(location)

    def _result(route: str, reason: str, target_file: str | None = None) -> dict[str, Any]:
        return {
            "route": route,
            "reason": reason,
            "file_path": target_file if target_file is not None else rel_path,
            "start_line": start_line,
            "end_line": end_line,
            "package": pkg_name,
            "finding": finding,
        }

    # 1) Explicit skip triage
    if triage in SKIP_TRIAGE:
        return _result("skip", f"triage:{triage}")

    # 2) Secrets always require human action (key rotation / history cleanup)
    if (
        tool in SECRET_TOOLS
        or triage == "secret_review_required"
        or bool(cwes & SECRET_CWES)
        or any(tok in rule_lower for tok in SECRET_RULE_TOKENS)
    ):
        return _result("manual_only", "secret_requires_human_rotation")

    # 3) DAST-only or URL locations have no server source file to patch
    if tool in DAST_ONLY_TOOLS or URL_RE.match(location):
        return _result("manual_only", "dast_url_without_source_mapping")

    # 4) Dependency / SCA policy
    if tool in SCA_TOOLS:
        if meta.get("major_bump") is True:
            return _result("manual_only", "breaking_major_upgrade")
        fix_av = meta.get("fix_available")
        fixed_ref = meta.get("fixed")
        if fix_av is False or (fix_av is None and not fixed_ref):
            return _result("manual_only", "no_fix_available")
        if meta.get("is_direct") is False:
            return _result("manual_only", "transitive_dependency_upgrade_parent")
        if not rel_path:
            return _result("manual_only", "missing_manifest_path")
        base_name = PurePosixPath(rel_path).name.lower()
        if base_name in LOCKFILE_TO_MANIFEST:
            parent = PurePosixPath(rel_path).parent
            mapped = LOCKFILE_TO_MANIFEST[base_name]
            manifest_rel = mapped if str(parent) == "." else f"{parent.as_posix()}/{mapped}"
            return _result("dependency_policy", "safe_direct_dependency_upgrade", target_file=manifest_rel)
        return _result("dependency_policy", "safe_direct_dependency_upgrade")

    # 5) Mobile/binary artifact tools cannot be patched as text source
    if tool == "mobsf" or not rel_path:
        return _result("manual_only", "no_editable_source_path")

    # 6) Check sensitive files & binary/unsupported extensions
    if is_sensitive_file(rel_path):
        return _result("manual_only", "sensitive_file_blocked")

    ext = PurePosixPath(rel_path).suffix.lower()
    if ext in BINARY_OR_UNSUPPORTED_EXTS:
        return _result("manual_only", f"binary_or_unsupported:{BINARY_OR_UNSUPPORTED_EXTS[ext]}")

    # 7) Skip files that Semgrep failed to parse completely
    if partial_parse_paths and rel_path in partial_parse_paths:
        return _result("manual_only", "partial_parsing_in_source_file")

    # 7b) Pinning GitHub Actions to 40-char commit SHAs requires external registry lookup
    if any(tok in rule_lower for tok in EXTERNAL_SHA_PIN_RULE_TOKENS):
        return _result("manual_only", "requires_external_sha_pinning")

    # 8) General source / config findings
    if tool in SOURCE_CODE_TOOLS:
        return _result("auto_fix", "source_or_config_finding")

    return _result("manual_only", f"unsupported_tool_for_autofix:{tool or 'unknown'}")


def classify_findings(
    findings: list[dict[str, Any]],
    *,
    coverage_warnings: list[dict[str, Any]] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    partial_paths = extract_partial_parse_paths(coverage_warnings)
    buckets: dict[str, list[dict[str, Any]]] = {
        "auto_fix": [],
        "dependency_policy": [],
        "manual_only": [],
        "skip": [],
    }
    for f in findings:
        if not isinstance(f, dict):
            continue
        item = classify_finding(f, partial_parse_paths=partial_paths)
        buckets[item["route"]].append(item)
    return buckets
