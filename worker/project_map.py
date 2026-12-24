from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

try:
    from detector import (
        BINARY_OR_UNSUPPORTED_EXTS,
        EXCLUDE_DIRS,
        EXCLUDE_FILES,
        EXT_TO_LANG,
        MANIFEST_NAMES,
    )
except ImportError:
    EXCLUDE_DIRS = (
        ".git", ".hg", ".svn", "node_modules", ".next", ".nuxt", ".output",
        "dist", "build", "out", "coverage", "venv", ".venv", "__pycache__",
        ".pytest_cache", ".mypy_cache", "site-packages", "target", ".gradle",
        "bin", "obj", "packages", "vendor", "Pods", ".dart_tool",
        "DerivedData", ".terraform",
    )
    EXCLUDE_FILES = (
        "*.min.js", "*.min.css", "*.map", "*.pyc", "*.pyo", "*.class", "*.jar",
        "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "poetry.lock",
        "Pipfile.lock", "Cargo.lock", "composer.lock", "Gemfile.lock", "pubspec.lock",
    )
    EXT_TO_LANG = {
        ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
        ".ts": "typescript", ".tsx": "typescript", ".py": "python", ".java": "java",
        ".kt": "kotlin", ".go": "go", ".php": "php", ".rb": "ruby", ".cs": "csharp",
        ".rs": "rust", ".swift": "swift", ".dart": "dart", ".sh": "bash", ".bash": "bash",
        ".ps1": "powershell", ".sql": "sql", ".html": "html", ".vue": "vue", ".svelte": "svelte",
        ".yml": "yaml", ".yaml": "yaml", ".json": "json", ".toml": "toml", ".conf": "config",
    }
    BINARY_OR_UNSUPPORTED_EXTS = {
        ".apk": "android_package", ".aab": "android_bundle", ".ipa": "ios_package",
        ".exe": "windows_binary", ".dll": "windows_library", ".so": "native_binary",
    }
    MANIFEST_NAMES = {
        "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
        "requirements.txt", "pyproject.toml", "Pipfile", "go.mod", "Cargo.toml",
        "composer.json", "Gemfile", "pom.xml", "build.gradle", "build.gradle.kts",
    }

EXTRA_EXCLUDE_DIRS = {".ironguard_backups", "remediator_out"}

ALLOWED_ENV_TEMPLATES = {
    ".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults",
}
SENSITIVE_FILENAMES = {
    ".npmrc", ".pypirc", ".netrc", ".htpasswd",
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
    "credentials.json", "secrets.json", "secrets.yaml", "secrets.yml", "secrets.toml",
}
SENSITIVE_EXTS = {
    ".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".ovpn", ".der",
}
CODE_SCAN_EXTS = {
    ".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".go", ".rs", ".properties",
}
SAFE_SCRIPT_KEYS = {
    "typecheck", "type-check", "lint", "build", "test", "test:unit", "test:ci", "check", "verify",
}

_ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]{1,80})\s*=")
_ENV_KEY_ONLY_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,80}$")
_SCRIPT_PORT_RE = re.compile(r"(?:--port[=\s]+|-p\s+|\bPORT=)(\d{2,5})\b")
_COMPOSE_VAR_DEFAULT_RE = re.compile(r"\$\{[^:}]+:-(\d{2,5})\}")
_PORT_KW_RE = re.compile(r"\bport\s*=\s*(\d{2,5})\b")
_PORT_ENV_RE = re.compile(
    r"""\bport\s*=\s*(?:int\s*\(\s*)?os\.(?:getenv|environ\.get)\(\s*["']([A-Z][A-Z0-9_]{1,64})["']\s*,\s*["']?(\d{2,5})["']?\s*\)"""
)
_HOST_LITERAL_RE = re.compile(r"""\bhost\s*=\s*["']([^"'\s]{1,64})["']""")
_HOST_ENV_RE = re.compile(
    r"""\bhost\s*=\s*os\.(?:getenv|environ\.get)\(\s*["']([A-Z][A-Z0-9_]{1,64})["']\s*,\s*["']([^"'\s]{1,64})["']\s*\)"""
)
_PY_ENV_REF_RE = re.compile(r"""os\.(?:getenv|environ\.get)\(\s*["']([A-Z][A-Z0-9_]{1,64})["']""")
_PY_ENVIRON_IDX_RE = re.compile(r"""os\.environ\[\s*["']([A-Z][A-Z0-9_]{1,64})["']\s*\]""")
_JS_ENV_REF_RE = re.compile(r"""\bprocess\.env\.([A-Z][A-Z0-9_]{1,64})\b""")
_JS_PORT_FALLBACK_RE = re.compile(r"""process\.env\.([A-Z][A-Z0-9_]{1,64})\s*(?:\|\||\?\?)\s*["']?(\d{2,5})["']?""")
_JS_LISTEN_NUM_RE = re.compile(r"""^\s*(\d{2,5})\b""")
_GO_LISTEN_RE = re.compile(r"""ListenAndServe\(\s*["'][^"']*:(\d{2,5})["']""")
_RUST_BIND_RE = re.compile(r"""\.bind\(\s*\(?\s*["'][^"']*["']\s*,\s*(\d{2,5})""")
_SPRING_PORT_RE = re.compile(r"""^\s*server\.port\s*[:=]\s*(\d{2,5})\b""", re.MULTILINE)
_LOCAL_URL_RE = re.compile(
    r"""\b(https?|wss?)://(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]):(\d{2,5})\b""",
    re.IGNORECASE,
)
_NGINX_LISTEN_RE = re.compile(r"""^\s*listen\s+([^;\s]+)""", re.IGNORECASE)
_NGINX_SERVER_NAME_RE = re.compile(r"""^\s*server_name\s+([^;]+)""", re.IGNORECASE)
_NGINX_PROXY_PASS_RE = re.compile(r"""^\s*proxy_pass\s+([^;\s]+)""", re.IGNORECASE)
_NGINX_UPGRADE_RE = re.compile(r"""^\s*proxy_set_header\s+(?:Upgrade|Connection)\b""", re.IGNORECASE)
_HELPER_SCRIPT_RE = re.compile(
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
_DOCKERFILE_EXPOSE_RE = re.compile(r"^\s*EXPOSE\s+(.+)$", re.IGNORECASE)
_DOCKERFILE_CMD_RE = re.compile(r"^\s*(?:CMD|ENTRYPOINT)\s+(.+)$", re.IGNORECASE)
_DOCKERFILE_PORT_FLAG_RE = re.compile(r"""(?:--port["',\s=]+|-p["',\s=]+)(\d{2,5})\b""")
_MAKEFILE_TARGET_RE = re.compile(r"^(test|lint|check|verify|build)\s*:", re.MULTILINE)


def _valid_port(val: int | str) -> int | None:
    try:
        p = int(val)
    except (TypeError, ValueError):
        return None
    return p if 1 <= p <= 65535 else None


def _is_allowed_env_template(lower_name: str) -> bool:
    return lower_name in ALLOWED_ENV_TEMPLATES or lower_name.endswith(".env.example")


def _is_sensitive_file(lower_name: str, ext: str) -> bool:
    if _is_allowed_env_template(lower_name):
        return False
    if lower_name == ".env" or lower_name.startswith(".env."):
        return True
    if lower_name in SENSITIVE_FILENAMES:
        return True
    if lower_name.startswith("service-account") and ext == ".json":
        return True
    if ext in SENSITIVE_EXTS:
        return True
    return False


def _is_excluded_file(lower_name: str) -> bool:
    return any(fnmatch.fnmatch(lower_name, pat.lower()) for pat in EXCLUDE_FILES)


def _is_helper_script(rel: str) -> bool:
    norm = rel.replace("\\", "/")
    if re.search(r"\.(?:test|spec)\.(?:c?js|mjs|jsx?|tsx?|py)$", norm, re.IGNORECASE) or re.search(
        r"(?:^|/)__tests__/", norm, re.IGNORECASE
    ):
        return True
    if re.search(r"(?:^|/)(?:app|src/app|pages|src/pages)/api/", norm, re.IGNORECASE):
        return False
    return bool(_HELPER_SCRIPT_RE.search(norm))


def _safe_read_text(path: Path, max_bytes: int = 262_144) -> str:
    try:
        if path.is_symlink() or not path.is_file():
            return ""
        if path.stat().st_size > max_bytes:
            return ""
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _extract_balanced_call_args(text: str, open_paren_idx: int, limit: int = 500) -> str:
    depth = 0
    in_quote: str | None = None
    escaped = False
    end = min(len(text), open_paren_idx + limit)
    for i in range(open_paren_idx, end):
        ch = text[i]
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"'):
            in_quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren_idx + 1 : i]
    return text[open_paren_idx + 1 : end]


def _extract_env_template_vars(text: str) -> list[str]:
    names: set[str] = set()
    for line in text.splitlines():
        m = _ENV_LINE_RE.match(line)
        if m:
            names.add(m.group(1))
    return sorted(names)


def _clean_origin(raw_url: str) -> tuple[str | None, int | None]:
    candidate = raw_url.strip().strip("'\"")
    if not candidate.startswith(("http://", "https://", "ws://", "wss://")):
        return None, None
    try:
        p = urlparse(candidate)
    except ValueError:
        return None, None
    if not p.hostname:
        return None, None
    host = p.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = p.port
    except ValueError:
        port = None
    origin = f"{p.scheme}://{host}" + (f":{port}" if port else "")
    return origin, port


def _strip_yaml_comment(line: str) -> str:
    in_q: str | None = None
    for i, ch in enumerate(line):
        if ch in ("'", '"'):
            in_q = None if in_q == ch else (ch if in_q is None else in_q)
        elif ch == "#" and in_q is None:
            return line[:i]
    return line


def _parse_compose_port_item(raw: str) -> int | None:
    cleaned = _COMPOSE_VAR_DEFAULT_RE.sub(r"\1", raw.strip().strip("'\""))
    if "/" in cleaned:
        cleaned = cleaned.split("/", 1)[0]
    parts = [p.strip() for p in cleaned.split(":") if p.strip()]
    if not parts:
        return None
    return _valid_port(parts[-1])


def _parse_docker_compose(rel: str, text: str) -> tuple[list[dict[str, Any]], set[str]]:
    services: list[dict[str, Any]] = []
    env_keys: set[str] = set()

    in_services = False
    services_indent = -1
    svc_indent = -1
    current_svc: dict[str, Any] | None = None
    current_section: str | None = None
    section_indent = -1

    def _flush() -> None:
        if current_svc:
            current_svc["ports"] = sorted(set(current_svc["ports"]))
            current_svc["expose"] = sorted(set(current_svc["expose"]))
            current_svc["env_keys"] = sorted(set(current_svc["env_keys"]))
            current_svc["depends_on"] = sorted(set(current_svc["depends_on"]))
            services.append(current_svc)

    for raw_line in text.splitlines():
        line = _strip_yaml_comment(raw_line).rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()

        if not in_services:
            if stripped == "services:":
                in_services = True
                services_indent = indent
            continue

        if indent <= services_indent and not stripped.startswith("-"):
            _flush()
            current_svc = None
            in_services = False
            if stripped == "services:":
                in_services = True
                services_indent = indent
            continue

        if svc_indent == -1 and indent > services_indent and stripped.endswith(":"):
            svc_indent = indent

        if indent == svc_indent and stripped.endswith(":") and not stripped.startswith("-"):
            _flush()
            svc_name = stripped[:-1].strip().strip("'\"")
            current_svc = {
                "name": svc_name,
                "source_file": rel,
                "ports": [],
                "expose": [],
                "build_context": None,
                "env_keys": [],
                "depends_on": [],
            }
            current_section = None
            section_indent = -1
            continue

        if current_svc is None:
            continue

        if indent <= section_indent and not stripped.startswith("-"):
            current_section = None
            section_indent = -1

        if current_section is None and ":" in stripped and not stripped.startswith("-"):
            key, val = stripped.split(":", 1)
            key = key.strip()
            val = val.strip().strip("'\"")
            if key in {"ports", "expose", "environment", "depends_on"}:
                current_section = key
                section_indent = indent
            elif key == "build":
                if val:
                    current_svc["build_context"] = val
                else:
                    current_section = "build"
                    section_indent = indent
            continue

        if current_section == "ports":
            if stripped.startswith("-"):
                item = stripped[1:].strip()
                if not item.startswith(("target:", "published:")):
                    p = _parse_compose_port_item(item)
                    if p:
                        current_svc["ports"].append(p)
            elif ":" in stripped:
                k, v = stripped.split(":", 1)
                if k.strip() in {"target", "published"}:
                    p = _valid_port(v.strip().strip("'\""))
                    if p:
                        current_svc["ports"].append(p)
        elif current_section == "expose":
            if stripped.startswith("-"):
                p = _valid_port(stripped[1:].strip().strip("'\""))
                if p:
                    current_svc["expose"].append(p)
        elif current_section == "build":
            if stripped.startswith("context:"):
                ctx = stripped.split(":", 1)[1].strip().strip("'\"")
                if ctx:
                    current_svc["build_context"] = ctx
        elif current_section == "depends_on":
            if stripped.startswith("-"):
                dep = stripped[1:].strip().strip("'\"")
                if dep:
                    current_svc["depends_on"].append(dep)
            elif ":" in stripped:
                dep = stripped.split(":", 1)[0].strip().strip("'\"")
                if dep:
                    current_svc["depends_on"].append(dep)
        elif current_section == "environment":
            candidate = stripped[1:].strip() if stripped.startswith("-") else stripped
            candidate = candidate.strip("'\"")
            if "=" in candidate:
                ek = candidate.split("=", 1)[0].strip()
            elif ":" in candidate:
                ek = candidate.split(":", 1)[0].strip()
            else:
                ek = candidate
            if _ENV_KEY_ONLY_RE.match(ek):
                current_svc["env_keys"].append(ek)
                env_keys.add(ek)

    _flush()
    return services, env_keys


def _parse_dockerfile(rel: str, text: str) -> dict[str, Any] | None:
    ports: set[int] = set()
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m_exp = _DOCKERFILE_EXPOSE_RE.match(s)
        if m_exp:
            for tok in m_exp.group(1).split():
                tok_num = tok.split("/", 1)[0]
                p = _valid_port(tok_num)
                if p:
                    ports.add(p)
            continue
        m_cmd = _DOCKERFILE_CMD_RE.match(s)
        if m_cmd:
            for pm in _DOCKERFILE_PORT_FLAG_RE.findall(m_cmd.group(1)):
                p = _valid_port(pm)
                if p:
                    ports.add(p)
    if not ports:
        return None
    return {
        "file_path": rel,
        "dir": Path(rel).parent.as_posix(),
        "ports": sorted(ports),
    }


def _parse_nginx_conf(rel: str, text: str) -> dict[str, Any] | None:
    is_nginx = "nginx" in rel.lower() or (
        ("proxy_pass" in text or "server_name" in text) and "listen" in text
    )
    if not is_nginx:
        return None
    listen_ports: set[int] = set()
    server_names: set[str] = set()
    upstreams: list[dict[str, Any]] = []
    seen_up: set[str] = set()
    has_ws_headers = False

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if _NGINX_UPGRADE_RE.match(line):
            has_ws_headers = True
        ml = _NGINX_LISTEN_RE.match(line)
        if ml:
            tok = ml.group(1).strip()
            if ":" in tok:
                tok = tok.rsplit(":", 1)[-1]
            p = _valid_port(tok)
            if p:
                listen_ports.add(p)
        ms = _NGINX_SERVER_NAME_RE.match(line)
        if ms:
            for tok in ms.group(1).split():
                if tok != "_" and len(server_names) < 10:
                    server_names.add(tok)
        mp = _NGINX_PROXY_PASS_RE.match(line)
        if mp:
            origin, port = _clean_origin(mp.group(1))
            if origin and origin not in seen_up:
                seen_up.add(origin)
                upstreams.append({"origin": origin, "port": port})

    return {
        "file_path": rel,
        "listen_ports": sorted(listen_ports),
        "server_names": sorted(server_names),
        "upstreams": upstreams,
        "has_ws_upgrade_headers": has_ws_headers,
    }


def _parse_package_json(rel: str, text: str) -> dict[str, Any] | None:
    try:
        pkg = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(pkg, dict):
        return None

    deps: dict[str, Any] = {}
    for sec in ("dependencies", "devDependencies", "peerDependencies"):
        val = pkg.get(sec)
        if isinstance(val, dict):
            deps.update(val)

    frameworks: list[str] = []
    roles: set[str] = set()
    default_ports: list[int] = []

    if "next" in deps:
        frameworks.append("nextjs")
        roles.add("frontend")
        default_ports.append(3000)
    if "nuxt" in deps:
        frameworks.append("nuxt")
        roles.add("frontend")
        default_ports.append(3000)
    if "vite" in deps:
        frameworks.append("vite")
        roles.add("frontend")
        default_ports.append(5173)
    if "astro" in deps:
        frameworks.append("astro")
        roles.add("frontend")
        default_ports.append(4321)
    if "@angular/core" in deps:
        frameworks.append("angular")
        roles.add("frontend")
        default_ports.append(4200)
    if any(k in deps for k in ("react", "vue", "svelte")):
        roles.add("frontend")
    if any(k in deps for k in ("express", "fastify", "koa", "@nestjs/core", "hono")):
        frameworks.append("node-api")
        roles.add("backend")
    if "electron" in deps:
        frameworks.append("electron")
        roles.add("desktop")

    scripts = pkg.get("scripts") if isinstance(pkg.get("scripts"), dict) else {}
    script_ports: list[int] = []
    safe_scripts: list[str] = []
    for k, v in scripts.items():
        if not isinstance(k, str):
            continue
        kl = k.strip().lower()
        if kl in SAFE_SCRIPT_KEYS or kl.startswith(("test:", "lint:", "typecheck:")):
            safe_scripts.append(k)
        if isinstance(v, str) and any(tag in kl for tag in ("dev", "start", "serve", "preview")):
            for pm in _SCRIPT_PORT_RE.findall(v):
                p = _valid_port(pm)
                if p:
                    script_ports.append(p)

    pkg_dir = Path(rel).parent.as_posix()
    ports = sorted(set(script_ports)) if script_ports else sorted(set(default_ports))
    port_source = "package_script" if script_ports else ("framework_default" if default_ports else None)

    return {
        "file_path": rel,
        "dir": pkg_dir,
        "name": str(pkg.get("name") or "")[:80] or None,
        "roles": sorted(roles),
        "frameworks": sorted(set(frameworks)),
        "ports": ports,
        "port_source": port_source,
        "safe_scripts": sorted(set(safe_scripts)),
    }


def _scan_code_file(
    rel: str, ext: str, text: str, is_helper: bool
) -> tuple[list[dict[str, Any]], set[str], list[dict[str, Any]]]:
    server_hits: list[dict[str, Any]] = []
    env_vars: set[str] = set()
    url_refs: list[dict[str, Any]] = []

    if ext == ".py":
        env_vars.update(_PY_ENV_REF_RE.findall(text))
        env_vars.update(_PY_ENVIRON_IDX_RE.findall(text))

        framework = None
        if "FastAPI(" in text:
            framework = "fastapi"
        elif "Flask(" in text:
            framework = "flask"

        cors_lines: list[dict[str, Any]] = []
        for m_cors in re.finditer(r"\bCORSMiddleware\b", text):
            line_start = text.rfind("\n", 0, m_cors.start()) + 1
            line_end = text.find("\n", m_cors.end())
            full_line = text[line_start:] if line_end == -1 else text[line_start:line_end]
            if re.match(r"^\s*(?:from|import)\s+", full_line):
                continue
            paren = text.find("(", max(0, m_cors.start() - 25), m_cors.end() + 40)
            args = _extract_balanced_call_args(text, paren, 500) if paren != -1 else ""
            ln = text.count("\n", 0, m_cors.start()) + 1
            cors_lines.append({
                "line": ln,
                "has_wildcard_origin": bool(re.search(r"""allow_origins\s*=\s*\[\s*["']\*["']\s*\]""", args)),
            })

        for m_uv in re.finditer(r"\buvicorn\.run\s*\(", text):
            args = _extract_balanced_call_args(text, m_uv.end() - 1, 500)
            ln = text.count("\n", 0, m_uv.start()) + 1
            port = None
            port_env = None
            host_default = None
            host_env = None

            m_pe = _PORT_ENV_RE.search(args)
            if m_pe:
                port_env = m_pe.group(1)
                port = _valid_port(m_pe.group(2))
            else:
                m_pk = _PORT_KW_RE.search(args)
                if m_pk:
                    port = _valid_port(m_pk.group(1))

            m_he = _HOST_ENV_RE.search(args)
            if m_he:
                host_env = m_he.group(1)
                host_default = m_he.group(2)
            else:
                m_hl = _HOST_LITERAL_RE.search(args)
                if m_hl:
                    host_default = m_hl.group(1)

            server_hits.append({
                "file_path": rel,
                "dir": Path(rel).parent.as_posix(),
                "role": "backend",
                "framework": framework or "uvicorn",
                "line": ln,
                "port": port,
                "port_env": port_env,
                "host_default": host_default,
                "host_env": host_env,
                "cors": cors_lines,
            })

        if not server_hits and framework and not is_helper:
            m_run = re.search(r"\.run\s*\(([^)]{0,300})", text)
            port = None
            if m_run:
                m_pk = _PORT_KW_RE.search(m_run.group(1))
                if m_pk:
                    port = _valid_port(m_pk.group(1))
            if port or cors_lines:
                server_hits.append({
                    "file_path": rel,
                    "dir": Path(rel).parent.as_posix(),
                    "role": "backend",
                    "framework": framework,
                    "line": None,
                    "port": port,
                    "port_env": None,
                    "host_default": None,
                    "host_env": None,
                    "cors": cors_lines,
                })

    elif ext in {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}:
        env_vars.update(_JS_ENV_REF_RE.findall(text))
        fallback_ports = {k: _valid_port(v) for k, v in _JS_PORT_FALLBACK_RE.findall(text)}
        for m_ls in re.finditer(r"\.listen\s*\(", text):
            if is_helper:
                continue
            args = _extract_balanced_call_args(text, m_ls.end() - 1, 200)
            ln = text.count("\n", 0, m_ls.start()) + 1
            port = None
            port_env = None
            m_num = _JS_LISTEN_NUM_RE.match(args)
            if m_num:
                port = _valid_port(m_num.group(1))
            else:
                m_pe = _JS_PORT_FALLBACK_RE.search(args)
                if m_pe:
                    port_env = m_pe.group(1)
                    port = _valid_port(m_pe.group(2))
                elif "PORT" in fallback_ports and "PORT" in args:
                    port_env = "PORT"
                    port = fallback_ports["PORT"]
            if port:
                server_hits.append({
                    "file_path": rel,
                    "dir": Path(rel).parent.as_posix(),
                    "role": "backend",
                    "framework": "node-server",
                    "line": ln,
                    "port": port,
                    "port_env": port_env,
                    "host_default": None,
                    "host_env": None,
                    "cors": [],
                })

    elif ext == ".go":
        for m_go in _GO_LISTEN_RE.finditer(text):
            p = _valid_port(m_go.group(1))
            if p:
                server_hits.append({
                    "file_path": rel,
                    "dir": Path(rel).parent.as_posix(),
                    "role": "backend",
                    "framework": "go-http",
                    "line": text.count("\n", 0, m_go.start()) + 1,
                    "port": p,
                    "port_env": None,
                    "host_default": None,
                    "host_env": None,
                    "cors": [],
                })

    elif ext == ".rs":
        for m_rs in _RUST_BIND_RE.finditer(text):
            p = _valid_port(m_rs.group(1))
            if p:
                server_hits.append({
                    "file_path": rel,
                    "dir": Path(rel).parent.as_posix(),
                    "role": "backend",
                    "framework": "rust-http",
                    "line": text.count("\n", 0, m_rs.start()) + 1,
                    "port": p,
                    "port_env": None,
                    "host_default": None,
                    "host_env": None,
                    "cors": [],
                })

    elif ext == ".properties":
        for m_sp in _SPRING_PORT_RE.finditer(text):
            p = _valid_port(m_sp.group(1))
            if p:
                server_hits.append({
                    "file_path": rel,
                    "dir": Path(rel).parent.as_posix(),
                    "role": "backend",
                    "framework": "spring",
                    "line": text.count("\n", 0, m_sp.start()) + 1,
                    "port": p,
                    "port_env": None,
                    "host_default": None,
                    "host_env": None,
                    "cors": [],
                })

    if not is_helper:
        seen_line_origin: set[tuple[int, str]] = set()
        for m_u in _LOCAL_URL_RE.finditer(text):
            ln = text.count("\n", 0, m_u.start()) + 1
            scheme = m_u.group(1).lower()
            host = m_u.group(2).lower()
            port = _valid_port(m_u.group(3))
            if not port:
                continue
            origin = f"{scheme}://{host}:{port}"
            if (ln, origin) in seen_line_origin:
                continue
            seen_line_origin.add((ln, origin))
            url_refs.append({
                "file_path": rel,
                "line": ln,
                "origin": origin,
                "port": port,
                "scheme": scheme,
            })

    return server_hits, env_vars, url_refs


def build_project_map(
    repo_path: str | Path | None,
    *,
    project_context: dict[str, Any] | None = None,
    target_url: str | None = None,
    max_files: int = 800,
) -> dict[str, Any]:
    root = Path(repo_path) if repo_path else None
    if not root or not root.is_dir():
        return {
            "schema_version": 1,
            "available": False,
            "reason": "repo_path_missing_or_not_dir",
            "project_context": project_context or {},
            "files": [],
            "services": [],
            "topology": {
                "frontend_ports": [],
                "backend_ports": [],
                "proxy_ports": [],
                "suggested_local_origins": [],
                "proxy_upstreams": [],
                "local_url_refs": [],
            },
            "env_vars": {
                "from_templates": [],
                "from_compose": [],
                "referenced_in_code": [],
                "env_files_present": [],
            },
            "verification_commands": [],
            "helper_scripts": [],
            "binary_or_unsupported_artifacts": [],
            "coverage_notes": [],
        }

    exclude_dirs = set(EXCLUDE_DIRS) | EXTRA_EXCLUDE_DIRS
    code_files: list[str] = []
    manifests: set[str] = set()
    helper_scripts: list[str] = []
    binary_artifacts: list[dict[str, str]] = []
    env_files_present: list[str] = []
    sensitive_skipped_count = 0

    env_template_vars: set[str] = set()
    env_compose_vars: set[str] = set()
    env_code_vars: set[str] = set()

    lockfiles_by_dir: dict[str, str] = {}
    pkg_entries: list[dict[str, Any]] = []
    compose_services: list[dict[str, Any]] = []
    docker_hits: list[dict[str, Any]] = []
    nginx_entries: list[dict[str, Any]] = []
    server_hits: list[dict[str, Any]] = []
    local_url_refs: list[dict[str, Any]] = []

    tsconfig_dirs: list[str] = []
    pytest_dirs: set[str] = set()
    has_python_tests_dir: set[str] = set()
    go_mod_dirs: list[str] = []
    cargo_dirs: list[str] = []
    makefile_targets: list[dict[str, str]] = []

    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        pruned: list[str] = []
        for d in sorted(dirnames):
            if d in exclude_dirs:
                continue
            full_d = Path(dirpath) / d
            if full_d.is_symlink():
                continue
            pruned.append(d)
        dirnames[:] = pruned

        cur_dir_rel = Path(dirpath).relative_to(root).as_posix()
        if Path(dirpath).name.lower() in {"tests", "test", "__tests__"}:
            parent_rel = Path(dirpath).parent.relative_to(root).as_posix()
            if any(f.endswith(".py") for f in filenames):
                has_python_tests_dir.add(parent_rel)

        for fname in sorted(filenames):
            full_p = Path(dirpath) / fname
            if full_p.is_symlink():
                continue
            rel = full_p.relative_to(root).as_posix()
            lower = fname.lower()
            ext = full_p.suffix.lower()

            if lower == "pnpm-lock.yaml":
                lockfiles_by_dir[cur_dir_rel] = "pnpm"
            elif lower == "yarn.lock":
                lockfiles_by_dir[cur_dir_rel] = "yarn"
            elif lower == "package-lock.json":
                lockfiles_by_dir[cur_dir_rel] = "npm"

            if _is_sensitive_file(lower, ext):
                sensitive_skipped_count += 1
                if (lower == ".env" or lower.startswith(".env.")) and len(env_files_present) < 30:
                    env_files_present.append(rel)
                continue

            if ext in BINARY_OR_UNSUPPORTED_EXTS:
                if len(binary_artifacts) < 50:
                    binary_artifacts.append({"path": rel, "kind": BINARY_OR_UNSUPPORTED_EXTS[ext]})
                continue

            if fname in MANIFEST_NAMES or lower.endswith((".csproj", ".sln")):
                manifests.add(rel)

            if _is_allowed_env_template(lower):
                env_template_vars.update(_extract_env_template_vars(_safe_read_text(full_p)))
                code_files.append(rel)
                continue

            if _is_excluded_file(lower):
                continue

            is_helper = _is_helper_script(rel)
            if is_helper and len(helper_scripts) < 120:
                helper_scripts.append(rel)

            if ext in EXT_TO_LANG or lower in {"dockerfile", "makefile"} or lower.startswith("dockerfile."):
                code_files.append(rel)

            if lower == "package.json":
                pe = _parse_package_json(rel, _safe_read_text(full_p))
                if pe:
                    pkg_entries.append(pe)
            elif lower.startswith(("docker-compose", "compose")) and ext in {".yml", ".yaml"}:
                svcs, cenv = _parse_docker_compose(rel, _safe_read_text(full_p))
                compose_services.extend(svcs)
                env_compose_vars.update(cenv)
            elif lower == "dockerfile" or lower.startswith("dockerfile."):
                dh = _parse_dockerfile(rel, _safe_read_text(full_p))
                if dh:
                    docker_hits.append(dh)
            elif ext == ".conf":
                ne = _parse_nginx_conf(rel, _safe_read_text(full_p))
                if ne:
                    nginx_entries.append(ne)
            elif lower == "tsconfig.json":
                tsconfig_dirs.append(cur_dir_rel)
            elif lower in {"pytest.ini", "conftest.py"}:
                pytest_dirs.add(cur_dir_rel)
            elif lower in {"pyproject.toml", "setup.cfg"}:
                pt = _safe_read_text(full_p).lower()
                if "[tool.pytest" in pt or "[pytest]" in pt or "pytest" in pt:
                    pytest_dirs.add(cur_dir_rel)
            elif lower == "go.mod":
                go_mod_dirs.append(cur_dir_rel)
            elif lower == "cargo.toml":
                cargo_dirs.append(cur_dir_rel)
            elif lower == "makefile":
                mk = _safe_read_text(full_p)
                for tgt in sorted(set(_MAKEFILE_TARGET_RE.findall(mk))):
                    makefile_targets.append({"dir": cur_dir_rel, "name": tgt, "cmd": f"make {tgt}"})
            elif ext in CODE_SCAN_EXTS:
                text = _safe_read_text(full_p)
                if text:
                    sh, ev, ur = _scan_code_file(rel, ext, text, is_helper=is_helper)
                    server_hits.extend(sh)
                    env_code_vars.update(ev)
                    local_url_refs.extend(ur)

    def _pkg_manager_for(d: str) -> str:
        return lockfiles_by_dir.get(d) or lockfiles_by_dir.get(".") or "npm"

    verification_commands: list[dict[str, Any]] = []
    seen_cmds: set[tuple[str, str]] = set()

    def _add_cmd(d: str, kind: str, cmd: str, source: str) -> None:
        key = (d, cmd)
        if key not in seen_cmds:
            seen_cmds.add(key)
            verification_commands.append({"dir": d, "kind": kind, "cmd": cmd, "source": source})

    for pe in pkg_entries:
        pm = _pkg_manager_for(pe["dir"])
        for sc in pe["safe_scripts"]:
            _add_cmd(pe["dir"], "script", f"{pm} run {sc}", pe["file_path"])
    for d in sorted(set(tsconfig_dirs)):
        pm = _pkg_manager_for(d)
        prefix = "pnpm exec" if pm == "pnpm" else ("yarn" if pm == "yarn" else "npx")
        _add_cmd(d, "typecheck", f"{prefix} tsc --noEmit", "tsconfig.json")
    for d in sorted(pytest_dirs | has_python_tests_dir):
        _add_cmd(d, "test", "pytest", "python_tests")
    for d in sorted(set(go_mod_dirs)):
        _add_cmd(d, "test", "go test ./...", "go.mod")
    for d in sorted(set(cargo_dirs)):
        _add_cmd(d, "test", "cargo test", "Cargo.toml")
    for mt in makefile_targets:
        _add_cmd(mt["dir"], "make", mt["cmd"], "Makefile")

    services: list[dict[str, Any]] = []
    frontend_ports: set[int] = set()
    backend_ports: set[int] = set()
    proxy_ports: set[int] = set()
    proxy_upstreams: list[dict[str, Any]] = []

    for pe in pkg_entries:
        if not pe["roles"]:
            continue
        services.append({
            "kind": "node_app",
            "name": pe["name"] or (pe["dir"] if pe["dir"] != "." else root.name),
            "dir": pe["dir"],
            "source_file": pe["file_path"],
            "roles": pe["roles"],
            "frameworks": pe["frameworks"],
            "ports": pe["ports"],
            "port_source": pe["port_source"],
        })
        if "frontend" in pe["roles"]:
            frontend_ports.update(pe["ports"])
        if "backend" in pe["roles"]:
            backend_ports.update(pe["ports"])

    for sh in server_hits:
        services.append({
            "kind": "server_entrypoint",
            "name": sh["dir"] if sh["dir"] != "." else Path(sh["file_path"]).stem,
            "dir": sh["dir"],
            "source_file": sh["file_path"],
            "line": sh["line"],
            "roles": [sh["role"]],
            "frameworks": [sh["framework"]],
            "ports": [sh["port"]] if sh["port"] else [],
            "port_env": sh["port_env"],
            "host_default": sh["host_default"],
            "host_env": sh["host_env"],
            "cors": sh["cors"],
        })
        if sh["port"]:
            backend_ports.add(sh["port"])

    for cs in compose_services:
        services.append({
            "kind": "compose_service",
            "name": cs["name"],
            "dir": cs["build_context"] or ".",
            "source_file": cs["source_file"],
            "ports": cs["ports"],
            "expose": cs["expose"],
            "depends_on": cs["depends_on"],
            "env_keys": cs["env_keys"],
        })

    for ne in nginx_entries:
        proxy_ports.update(ne["listen_ports"])
        proxy_upstreams.extend(ne["upstreams"])
        services.append({
            "kind": "reverse_proxy",
            "name": Path(ne["file_path"]).name,
            "source_file": ne["file_path"],
            "roles": ["proxy"],
            "listen_ports": ne["listen_ports"],
            "server_names": ne["server_names"],
            "upstreams": ne["upstreams"],
            "has_ws_upgrade_headers": ne["has_ws_upgrade_headers"],
        })

    if target_url:
        t_origin, t_port = _clean_origin(target_url)
    else:
        t_origin, t_port = None, None

    suggested_origins: list[str] = []
    if t_origin and t_origin not in suggested_origins:
        suggested_origins.append(t_origin)
    for fp in sorted(frontend_ports):
        for h in ("http://localhost", "http://127.0.0.1"):
            o = f"{h}:{fp}"
            if o not in suggested_origins:
                suggested_origins.append(o)

    unique_files = sorted(set(code_files))
    truncated = len(unique_files) > max_files

    coverage_notes: list[str] = []
    if truncated:
        coverage_notes.append(f"file_tree_truncated_to_{max_files}_of_{len(unique_files)}")
    if binary_artifacts:
        coverage_notes.append(f"binary_or_unsupported_artifacts_count={len(binary_artifacts)}")
    if sensitive_skipped_count:
        coverage_notes.append(f"sensitive_files_skipped_never_read={sensitive_skipped_count}")

    seen_up_keys: set[str] = set()
    dedup_upstreams: list[dict[str, Any]] = []
    for u in proxy_upstreams:
        if u["origin"] not in seen_up_keys:
            seen_up_keys.add(u["origin"])
            dedup_upstreams.append(u)

    return {
        "schema_version": 1,
        "available": True,
        "total_code_files": len(unique_files),
        "files_truncated": truncated,
        "files": unique_files[:max_files],
        "manifests": sorted(manifests)[:100],
        "project_context": project_context or {},
        "services": services,
        "dockerfiles_with_ports": docker_hits,
        "topology": {
            "target_origin": t_origin,
            "target_port": t_port,
            "frontend_ports": sorted(frontend_ports),
            "backend_ports": sorted(backend_ports),
            "proxy_ports": sorted(proxy_ports),
            "suggested_local_origins": suggested_origins,
            "proxy_upstreams": dedup_upstreams,
            "local_url_refs": local_url_refs[:120],
        },
        "env_vars": {
            "from_templates": sorted(env_template_vars)[:120],
            "from_compose": sorted(env_compose_vars)[:120],
            "referenced_in_code": sorted(env_code_vars)[:120],
            "env_files_present": sorted(set(env_files_present)),
        },
        "verification_commands": verification_commands,
        "helper_scripts": sorted(set(helper_scripts)),
        "binary_or_unsupported_artifacts": binary_artifacts,
        "coverage_notes": coverage_notes,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build secret-free project_map.json for IronGuard.")
    parser.add_argument("--repo", required=True, help="Target repository directory (read-only)")
    parser.add_argument("--out", required=True, help="Output JSON path")
    parser.add_argument("--target-url", help="Optional target URL")
    parser.add_argument("--max-files", type=int, default=800, help="Max relative paths in tree")
    args = parser.parse_args(argv)

    data = build_project_map(args.repo, target_url=args.target_url, max_files=args.max_files)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    summary = {
        "out": str(out_path),
        "size_kb": round(out_path.stat().st_size / 1024, 1),
        "total_code_files": data["total_code_files"],
        "files_truncated": data["files_truncated"],
        "services": data["services"],
        "topology": data["topology"],
        "env_vars_counts": {k: len(v) for k, v in data["env_vars"].items()},
        "env_from_templates": data["env_vars"]["from_templates"],
        "env_files_present": data["env_vars"]["env_files_present"],
        "verification_commands": data["verification_commands"],
        "helper_scripts": data["helper_scripts"],
        "coverage_notes": data["coverage_notes"],
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
