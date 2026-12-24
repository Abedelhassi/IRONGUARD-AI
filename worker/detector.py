from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

EXCLUDE_DIRS: tuple[str, ...] = (
    ".git", ".hg", ".svn",
    "node_modules", ".next", ".nuxt", ".output", "dist", "build", "out", "coverage",
    "venv", ".venv", "__pycache__", ".pytest_cache", ".mypy_cache", "site-packages",
    "target", ".gradle", "bin", "obj", "packages", "vendor",
    "Pods", ".dart_tool", "DerivedData", ".terraform",
)

EXCLUDE_FILES: tuple[str, ...] = (
    "*.min.js", "*.min.css", "*.map", "*.pyc", "*.pyo", "*.class", "*.jar",
    "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
    "poetry.lock", "Pipfile.lock", "Cargo.lock", "composer.lock", "Gemfile.lock", "pubspec.lock",
)

EXT_TO_LANG: dict[str, str] = {
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".py": "python",
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".scala": "scala", ".groovy": "groovy",
    ".go": "go",
    ".php": "php",
    ".rb": "ruby",
    ".cs": "csharp", ".fs": "fsharp",
    ".rs": "rust",
    ".swift": "swift",
    ".dart": "dart",
    ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".hpp": "cpp",
    ".clj": "clojure", ".ex": "elixir", ".exs": "elixir", ".lua": "lua",
    ".pl": "perl", ".r": "r", ".sol": "solidity",
    ".sh": "bash", ".bash": "bash", ".ps1": "powershell",
    ".sql": "sql", ".html": "html", ".htm": "html", ".vue": "vue", ".svelte": "svelte",
    ".yml": "yaml", ".yaml": "yaml", ".json": "json", ".toml": "toml", ".xml": "xml",
    ".tf": "terraform", ".hcl": "hcl", ".graphql": "graphql", ".gql": "graphql",
    ".proto": "protobuf", ".conf": "config",
}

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
    ".m": "objective_c_outside_official_semgrep",
    ".mm": "objective_c_outside_official_semgrep",
}

MANIFEST_NAMES: set[str] = {
    "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
    "requirements.txt", "pyproject.toml", "Pipfile", "Pipfile.lock", "poetry.lock",
    "pom.xml", "build.gradle", "build.gradle.kts",
    "go.mod", "go.sum",
    "composer.json", "composer.lock",
    "Gemfile", "Gemfile.lock",
    "Cargo.toml", "Cargo.lock",
    "pubspec.yaml", "pubspec.lock",
    "Package.swift", "Podfile",
    "Chart.yaml",
}


def _safe_read_text(path: Path, max_bytes: int = 262_144) -> str:
    try:
        if path.stat().st_size > max_bytes:
            return ""
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def detect_project_context(repo_path: str | Path | None, *, target_url: str | None = None, declared_app_type: str = "auto") -> dict[str, Any]:
    languages: set[str] = set()
    frameworks: set[str] = set()
    manifests: list[str] = []
    app_types: set[str] = set()
    binary_artifacts: list[dict[str, str]] = []
    has_npm_lock = False
    has_nextjs = False
    has_nginx = False
    has_dockerfile = False
    has_python_reqs = False
    file_count = 0

    if target_url:
        app_types.add("web")

    root = Path(repo_path) if repo_path else None
    if root and root.is_dir():
        exclude_set = set(EXCLUDE_DIRS)
        for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
            # استبعاد مجلدات الحزم والمخرجات والروابط الرمزية أثناء المسح
            pruned: list[str] = []
            for d in dirnames:
                if d in exclude_set:
                    continue
                full_d = Path(dirpath) / d
                if full_d.is_symlink():
                    continue
                pruned.append(d)
            dirnames[:] = pruned

            for fname in filenames:
                full_p = Path(dirpath) / fname
                if full_p.is_symlink():
                    continue
                file_count += 1
                rel = full_p.relative_to(root).as_posix()
                lower = fname.lower()
                ext = full_p.suffix.lower()

                if ext in EXT_TO_LANG:
                    languages.add(EXT_TO_LANG[ext])

                if ext in BINARY_OR_UNSUPPORTED_EXTS and len(binary_artifacts) < 50:
                    binary_artifacts.append({"path": rel, "kind": BINARY_OR_UNSUPPORTED_EXTS[ext]})

                if fname in MANIFEST_NAMES or lower.endswith((".csproj", ".sln")):
                    manifests.append(rel)

                if lower == "package-lock.json":
                    has_npm_lock = True
                elif lower.startswith("next.config."):
                    has_nextjs = True
                    frameworks.add("nextjs")
                    app_types.add("web")
                elif lower == "dockerfile" or lower.startswith("dockerfile.") or lower.startswith("docker-compose"):
                    has_dockerfile = True
                    languages.add("dockerfile")
                    app_types.add("infra")
                elif "nginx" in lower and (ext == ".conf" or "nginx" in rel.lower()):
                    has_nginx = True
                    languages.add("nginx")
                    app_types.add("infra")
                elif lower == "androidmanifest.xml":
                    frameworks.add("android")
                    app_types.add("mobile")
                elif lower == "info.plist" and ("ios" in rel.lower() or "xcodeproj" in rel.lower() or "runner" in rel.lower()):
                    frameworks.add("ios")
                    app_types.add("mobile")
                elif lower == "tauri.conf.json":
                    frameworks.add("tauri")
                    app_types.add("desktop")
                elif lower == "pubspec.yaml":
                    txt = _safe_read_text(full_p)
                    if "flutter:" in txt:
                        frameworks.add("flutter")
                        app_types.add("mobile")
                elif lower == "package.json":
                    txt = _safe_read_text(full_p)
                    try:
                        pkg = json.loads(txt)
                    except json.JSONDecodeError:
                        pkg = {}
                    deps = {}
                    if isinstance(pkg, dict):
                        for section in ("dependencies", "devDependencies", "peerDependencies"):
                            sec = pkg.get(section)
                            if isinstance(sec, dict):
                                deps.update(sec)
                    if "next" in deps:
                        has_nextjs = True
                        frameworks.add("nextjs")
                        app_types.add("web")
                    if "react-native" in deps or "expo" in deps:
                        frameworks.add("react-native")
                        app_types.add("mobile")
                    if "electron" in deps:
                        frameworks.add("electron")
                        app_types.add("desktop")
                    if any(k in deps for k in ("express", "fastify", "koa", "@nestjs/core")):
                        frameworks.add("node-api")
                        app_types.add("api")
                    if any(k in deps for k in ("react", "vue", "svelte", "@angular/core", "vite")):
                        app_types.add("web")
                elif lower in ("requirements.txt", "pyproject.toml"):
                    has_python_reqs = True
                    txt = _safe_read_text(full_p).lower()
                    if "fastapi" in txt:
                        frameworks.add("fastapi")
                        app_types.add("api")
                    if "django" in txt:
                        frameworks.add("django")
                        app_types.add("web")
                    if "flask" in txt:
                        frameworks.add("flask")
                        app_types.add("api")
                    if any(k in txt for k in ("pyqt", "pyside", "tkinter", "kivy", "flet")):
                        frameworks.add("python-desktop")
                        app_types.add("desktop")
                elif lower.endswith(".csproj"):
                    txt = _safe_read_text(full_p).lower()
                    if any(k in txt for k in ("usewpf", "usewindowsforms", "usemaui")):
                        frameworks.add("dotnet-desktop")
                        app_types.add("desktop")
                    elif "microsoft.net.sdk.web" in txt:
                        frameworks.add("aspnet")
                        app_types.add("api")
                elif lower == "composer.json":
                    txt = _safe_read_text(full_p).lower()
                    if "laravel" in txt:
                        frameworks.add("laravel")
                        app_types.add("web")
                elif lower == "go.mod":
                    app_types.add("api")
                elif lower == "cargo.toml":
                    txt = _safe_read_text(full_p).lower()
                    if "tauri" in txt:
                        frameworks.add("tauri")
                        app_types.add("desktop")
                    elif "actix" in txt or "axum" in txt or "rocket" in txt:
                        app_types.add("api")
                elif ext == ".tf":
                    app_types.add("infra")

    if declared_app_type and declared_app_type != "auto":
        primary_app_type = declared_app_type
    elif "mobile" in app_types and ("web" in app_types or "api" in app_types):
        primary_app_type = "fullstack"
    elif len(app_types) == 1:
        primary_app_type = next(iter(app_types))
    elif "web" in app_types and "api" in app_types:
        primary_app_type = "fullstack"
    elif "mobile" in app_types:
        primary_app_type = "mobile"
    elif "desktop" in app_types:
        primary_app_type = "desktop"
    elif "api" in app_types:
        primary_app_type = "api"
    elif "web" in app_types:
        primary_app_type = "web"
    elif "infra" in app_types:
        primary_app_type = "infra"
    else:
        primary_app_type = "library"

    return {
        "primary_app_type": primary_app_type,
        "detected_app_types": sorted(app_types),
        "detected_languages": sorted(languages),
        "detected_frameworks": sorted(frameworks),
        "detected_manifests": sorted(set(manifests))[:100],
        "has_npm_lock": has_npm_lock,
        "has_nextjs": has_nextjs,
        "has_nginx": has_nginx,
        "has_dockerfile": has_dockerfile,
        "has_python_reqs": has_python_reqs,
        "file_count_scanned": file_count,
        "binary_or_unsupported_artifacts": binary_artifacts,
    }


def build_semgrep_exclude_args() -> list[str]:
    args: list[str] = []
    for d in EXCLUDE_DIRS:
        args.extend(["--exclude", d])
    for f in EXCLUDE_FILES:
        args.extend(["--exclude", f])
    return args