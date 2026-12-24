from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

EXCLUDE_DIRS: tuple[str, ...] = (
    ".git", ".hg", ".svn", "node_modules", ".next", ".nuxt", ".output",
    "dist", "build", "out", "coverage", "venv", ".venv", "__pycache__",
    ".pytest_cache", ".mypy_cache", "site-packages", "target", ".gradle",
    "bin", "obj", "packages", "vendor", "Pods", ".dart_tool", "DerivedData",
    ".terraform", ".ironguard_backups", ".backups",
)

EXT_TO_LANG: dict[str, str] = {
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".py": "python", ".pyw": "python",
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".scala": "scala", ".groovy": "groovy",
    ".go": "go", ".php": "php", ".rb": "ruby",
    ".cs": "csharp", ".fs": "fsharp", ".rs": "rust",
    ".swift": "swift", ".dart": "dart",
    ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".hpp": "cpp",
    ".clj": "clojure", ".ex": "elixir", ".exs": "elixir", ".lua": "lua",
    ".pl": "perl", ".r": "r", ".sol": "solidity",
    ".sh": "bash", ".bash": "bash", ".zsh": "bash", ".ps1": "powershell",
    ".sql": "sql", ".html": "html", ".htm": "html", ".vue": "vue", ".svelte": "svelte",
    ".css": "css", ".scss": "scss",
    ".yml": "yaml", ".yaml": "yaml", ".json": "json", ".toml": "toml",
    ".xml": "xml", ".svg": "xml", ".plist": "xml",
    ".tf": "terraform", ".hcl": "hcl",
    ".graphql": "graphql", ".gql": "graphql", ".proto": "protobuf",
    ".conf": "nginx", ".ini": "ini", ".cfg": "ini",
}

SPECIAL_FILENAMES: dict[str, str] = {
    "dockerfile": "dockerfile",
    ".npmrc": "npmrc",
    "makefile": "makefile",
    "gemfile": "ruby",
    "podfile": "ruby",
    "pipfile": "toml",
    "nginx.conf": "nginx",
}

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"\bsk-(?:or-v1-|proj-|ant-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}"),
)

_ASSIGN_SECRET_RE = re.compile(
    r"""(?i)((?:password|passwd|pwd|secret|api_?key|access_?token|auth_?token|private_?key|client_?secret)\s*[:=]\s*["'])([^"'\r\n]{8,})(["'])"""
)

_PLACEHOLDER_HINTS = (
    "example", "changeme", "placeholder", "your_", "your-", "dummy",
    "sample", "test_", "localhost", "<redacted", "${", "{{",
)


def detect_language(rel_path: str) -> str:
    p = PurePosixPath(rel_path)
    name_low = p.name.lower()
    if name_low in SPECIAL_FILENAMES:
        return SPECIAL_FILENAMES[name_low]
    if name_low.startswith("dockerfile."):
        return "dockerfile"
    if "nginx" in rel_path.lower() and p.suffix.lower() == ".conf":
        return "nginx"
    if name_low.startswith(".env"):
        return "dotenv"
    return EXT_TO_LANG.get(p.suffix.lower(), "text")


def _looks_like_placeholder(val: str) -> bool:
    low = val.strip().lower()
    return any(h in low for h in _PLACEHOLDER_HINTS)


def redact_secrets(text: str) -> tuple[str, dict[str, str]]:
    redaction_map: dict[str, str] = {}
    reverse_map: dict[str, str] = {}
    counter = 0

    def _stash(secret: str) -> str:
        nonlocal counter
        if secret in reverse_map:
            return reverse_map[secret]
        counter += 1
        token = f"<REDACTED_SECRET_{counter}>"
        redaction_map[token] = secret
        reverse_map[secret] = token
        return token

    out = text
    for pat in _SECRET_PATTERNS:
        out = pat.sub(lambda m: _stash(m.group(0)), out)

    def _sub_assign(m: re.Match[str]) -> str:
        prefix, val, quote = m.group(1), m.group(2), m.group(3)
        if _looks_like_placeholder(val):
            return m.group(0)
        return f"{prefix}{_stash(val)}{quote}"

    out = _ASSIGN_SECRET_RE.sub(_sub_assign, out)
    return out, redaction_map


def restore_redacted(text: str, redaction_map: dict[str, str]) -> str:
    out = text
    for placeholder, real in redaction_map.items():
        if placeholder in out:
            out = out.replace(placeholder, real)
    return out


def validate_redaction_preservation(
    old_code: str,
    new_code: str,
    redaction_map: dict[str, str],
) -> str | None:
    for placeholder in redaction_map:
        if placeholder in old_code and placeholder not in new_code:
            return f"Patch dropped redacted secret placeholder {placeholder}; refusing unsafe edit."
    return None


@dataclass
class FileBatch:
    file_path: str
    language: str
    route: str
    findings: list[dict[str, Any]]
    fingerprints: list[str]
    slices: list[dict[str, Any]]
    is_full_file: bool
    redaction_map: dict[str, str] = field(default_factory=dict)
    redaction_count: int = 0
    total_lines: int = 0
    project_context: dict[str, Any] = field(default_factory=dict)


def _compact_project_context(app_context: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(app_context, dict):
        return {}
    keep_keys = (
        "primary_app_type",
        "detected_languages",
        "detected_frameworks",
        "manifests",
        "uses_websockets",
        "uses_external_cdn",
        "uses_microphone",
    )
    return {k: app_context[k] for k in keep_keys if k in app_context}


def _merge_ranges(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not ranges:
        return []
    ordered = sorted(ranges)
    merged: list[list[int]] = [[ordered[0][0], ordered[0][1]]]
    for start, end in ordered[1:]:
        if start <= merged[-1][1] + 5:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [(a, b) for a, b in merged]


def _is_binary_file(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            chunk = fh.read(8192)
        return b"\x00" in chunk
    except OSError:
        return True


def build_file_batches(
    repo_root: Path,
    classified_items: list[dict[str, Any]],
    *,
    app_context: dict[str, Any] | None = None,
    context_padding: int = 50,
    full_file_max_lines: int = 260,
    full_file_max_bytes: int = 32_768,
) -> tuple[list[FileBatch], list[dict[str, Any]]]:
    repo_root_resolved = repo_root.resolve()
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in classified_items:
        fp = item.get("file_path")
        if fp:
            grouped[str(fp)].append(item)

    proj_ctx = _compact_project_context(app_context)
    batches: list[FileBatch] = []
    skipped: list[dict[str, Any]] = []

    for rel_path in sorted(grouped.keys()):
        items = grouped[rel_path]
        target = (repo_root_resolved / rel_path).resolve()
        try:
            target.relative_to(repo_root_resolved)
        except ValueError:
            skipped.append({"file_path": rel_path, "reason": "path_outside_repo_root"})
            continue

        if not target.is_file():
            skipped.append({"file_path": rel_path, "reason": "file_not_found"})
            continue
        if _is_binary_file(target):
            skipped.append({"file_path": rel_path, "reason": "binary_file_detected"})
            continue

        try:
            raw_bytes = target.read_bytes()
        except OSError as exc:
            skipped.append({"file_path": rel_path, "reason": f"read_error:{exc}"})
            continue
        try:
            raw_text = raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raw_text = raw_bytes.decode("utf-8", errors="replace")

        redacted_text, redaction_map = redact_secrets(raw_text)
        lines = redacted_text.splitlines(keepends=True)
        total_lines = len(lines)
        byte_len = len(redacted_text.encode("utf-8", errors="ignore"))

        # Decide full file vs focused slices
        if total_lines <= full_file_max_lines and byte_len <= full_file_max_bytes:
            is_full = True
            slices = [{"start_line": 1, "end_line": max(1, total_lines), "code": redacted_text}]
        else:
            is_full = False
            ranges: list[tuple[int, int]] = [(1, min(total_lines, 35))]
            for it in items:
                s = it.get("start_line")
                e = it.get("end_line") or s
                if isinstance(s, int) and s > 0:
                    w_start = max(1, s - context_padding)
                    w_end = min(total_lines, int(e) + context_padding)
                    ranges.append((w_start, w_end))
            merged = _merge_ranges(ranges)
            slices = [
                {
                    "start_line": a,
                    "end_line": b,
                    "code": "".join(lines[a - 1 : b]),
                }
                for a, b in merged
            ]

        slim_findings: list[dict[str, Any]] = []
        fingerprints: list[str] = []
        for idx, it in enumerate(items, 1):
            f = it["finding"]
            fp_val = str(f.get("fingerprint") or f"{rel_path}:{f.get('rule_id')}:{idx}")
            fingerprints.append(fp_val)
            meta = f.get("metadata_json") if isinstance(f.get("metadata_json"), dict) else (
                f.get("metadata") if isinstance(f.get("metadata"), dict) else {}
            )
            slim_meta = {
                k: meta[k]
                for k in ("package", "installed", "fixed", "is_direct", "major_bump", "fix_available")
                if k in meta
            }
            slim_findings.append(
                {
                    "fingerprint": fp_val,
                    "source_tool": f.get("source_tool"),
                    "rule_id": f.get("rule_id"),
                    "title": f.get("title"),
                    "severity": f.get("adjusted_severity") or f.get("original_severity"),
                    "cwe_list": f.get("cwe_list") or [],
                    "start_line": it.get("start_line"),
                    "end_line": it.get("end_line"),
                    "metadata": slim_meta,
                }
            )

        route = items[0]["route"]
        lang = detect_language(rel_path)
        batches.append(
            FileBatch(
                file_path=rel_path,
                language=lang,
                route=route,
                findings=slim_findings,
                fingerprints=fingerprints,
                slices=slices,
                is_full_file=is_full,
                redaction_map=redaction_map,
                redaction_count=len(redaction_map),
                total_lines=total_lines,
                project_context=proj_ctx,
            )
        )

    return batches, skipped


def batch_to_prompt_payload(batch: FileBatch) -> dict[str, Any]:
    return {
        "file_path": batch.file_path,
        "language": batch.language,
        "route": batch.route,
        "is_full_file": batch.is_full_file,
        "total_lines": batch.total_lines,
        "project_context": batch.project_context,
        "findings": batch.findings,
        "code_slices": batch.slices,
        "redaction_notice": (
            "If <REDACTED_SECRET_N> tokens appear in code_slices, keep them untouched verbatim."
            if batch.redaction_count
            else ""
        ),
    }


def _compact_project_topology(project_map: dict | None, file_path: str) -> dict | None:
    if not isinstance(project_map, dict):
        return None

    def _norm(val: str | None) -> str:
        s = (val or "").strip().replace("\\", "/")
        while s.startswith("./") or s.startswith("/"):
            s = s[2:] if s.startswith("./") else s[1:]
        return s

    norm_fp = _norm(file_path)
    services = project_map.get("services") or []
    current_service = None
    for svc in services:
        if _norm(svc.get("source_file")) == norm_fp:
            current_service = svc
            break
    if current_service is None:
        best_len = -1
        for svc in services:
            d = _norm(svc.get("dir"))
            if d and d != "." and (norm_fp == d or norm_fp.startswith(d + "/")):
                if len(d) > best_len:
                    current_service = svc
                    best_len = len(d)

    compact_services = []
    for svc in services:
        item = {
            "name": svc.get("name"),
            "roles": svc.get("roles") or [],
            "ports": svc.get("ports") or svc.get("listen_ports") or [],
            "source_file": svc.get("source_file"),
        }
        if svc.get("dir"):
            item["dir"] = svc.get("dir")
        if svc.get("frameworks"):
            item["frameworks"] = svc.get("frameworks")
        compact_services.append(item)

    topo = project_map.get("topology") or {}
    env_vars = project_map.get("env_vars") or {}
    return {
        "current_service": (
            {
                "name": current_service.get("name"),
                "roles": current_service.get("roles") or [],
                "ports": current_service.get("ports") or current_service.get("listen_ports") or [],
                "source_file": current_service.get("source_file"),
            }
            if current_service
            else None
        ),
        "services": compact_services,
        "topology": {
            "target_origin": topo.get("target_origin"),
            "target_port": topo.get("target_port"),
            "frontend_ports": topo.get("frontend_ports") or [],
            "backend_ports": topo.get("backend_ports") or [],
            "proxy_ports": topo.get("proxy_ports") or [],
            "suggested_local_origins": topo.get("suggested_local_origins") or [],
            "proxy_upstreams": topo.get("proxy_upstreams") or [],
        },
        "env_from_templates": env_vars.get("from_templates") or [],
        "verification_commands": project_map.get("verification_commands") or [],
        "rule": (
            "Respect service port assignments and topology. Never bind a service to another service's port. "
            "For backend CORS defaults, allow frontend/target origins (from suggested_local_origins or target_origin) "
            "rather than the backend's own port, and prefer reading origins/ports from environment variables with safe defaults."
        ),
    }
