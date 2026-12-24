from __future__ import annotations

import os
import re
import shutil
import stat
import zipfile
from pathlib import Path
from typing import Any
from urllib.parse import quote, urljoin, urlparse

import httpx

OWNER_REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
SKIP_DIRS = {".git", "node_modules", ".next", "__pycache__", ".venv", "venv", "__MACOSX"}
ALLOWED_GITHUB_HOSTS = {"api.github.com", "codeload.github.com", "github.com"}


class RepoImportError(Exception):
    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def _env_int(name: str, default: int) -> int:
    try:
        v = int(os.getenv(name, str(default)).strip())
        return v if v > 0 else default
    except ValueError:
        return default


def get_limits() -> dict[str, int]:
    max_upload_mb = _env_int("MAX_ZIP_UPLOAD_MB", 50)
    max_extract_mb = _env_int("MAX_ZIP_EXTRACT_MB", 200)
    max_files = _env_int("MAX_ZIP_FILES", 10000)
    return {
        "max_upload_mb": max_upload_mb,
        "max_upload_bytes": max_upload_mb * 1024 * 1024,
        "max_extract_mb": max_extract_mb,
        "max_extract_bytes": max_extract_mb * 1024 * 1024,
        "max_single_file_bytes": 50 * 1024 * 1024,
        "max_files": max_files,
    }


def _is_allowed_github_host(host: str | None) -> bool:
    if not host:
        return False
    h = host.lower()
    return h in ALLOWED_GITHUB_HOSTS or h.endswith(".githubusercontent.com")


def parse_github_repo(repo_url: str, explicit_ref: str | None = None) -> tuple[str, str, str | None]:
    raw = (repo_url or "").strip()
    if not raw:
        raise RepoImportError("GitHub repository URL or owner/repo is required.")

    ref = (explicit_ref or "").strip() or None
    if re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+", raw):
        owner, repo = raw.split("/", 1)
    else:
        parsed = urlparse(raw)
        if parsed.scheme != "https" or (parsed.hostname or "").lower() != "github.com":
            raise RepoImportError("Only https://github.com/owner/repo URLs or owner/repo shorthand are allowed.")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise RepoImportError("GitHub URL must not contain credentials, query parameters, or fragments.")
        parts = [p for p in parsed.path.split("/") if p]
        if len(parts) < 2:
            raise RepoImportError("Invalid GitHub repository URL. Expected github.com/owner/repo.")
        owner, repo = parts[0], parts[1]
        if len(parts) >= 4 and parts[2] == "tree" and not ref:
            ref = "/".join(parts[3:])

    if repo.endswith(".git"):
        repo = repo[:-4]

    if not OWNER_REPO_RE.match(owner) or owner in {".", ".."}:
        raise RepoImportError("Invalid GitHub owner name.")
    if not OWNER_REPO_RE.match(repo) or repo in {".", ".."}:
        raise RepoImportError("Invalid GitHub repository name.")

    if ref:
        if ".." in ref or "\\" in ref or any(c.isspace() or ord(c) < 32 for c in ref) or len(ref) > 200:
            raise RepoImportError("Invalid branch/tag/commit ref.")

    return owner, repo, ref


def _normalize_zip_parts(filename: str) -> list[str] | None:
    if not filename or "\x00" in filename:
        raise RepoImportError("ZIP entry contains an invalid filename.")
    norm = filename.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        raise RepoImportError("ZIP archive contains absolute paths (blocked).")
    parts = [p for p in norm.split("/") if p and p != "."]
    if any(p == ".." for p in parts):
        raise RepoImportError("ZIP archive contains path traversal entries (blocked).")
    return parts or None


def safe_extract_zip(zip_path: Path, dest_dir: Path) -> dict[str, int]:
    limits = get_limits()
    if not zip_path.is_file() or not zipfile.is_zipfile(zip_path):
        raise RepoImportError("Uploaded file is not a valid ZIP archive.")

    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest_dir.resolve()
    files_extracted = 0
    total_bytes = 0

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            file_entries: list[tuple[zipfile.ZipInfo, list[str]]] = []
            for info in zf.infolist():
                if info.is_dir():
                    continue
                mode = info.external_attr >> 16
                if stat.S_ISLNK(mode):
                    continue
                parts = _normalize_zip_parts(info.filename)
                if not parts:
                    continue
                if any(seg in SKIP_DIRS for seg in parts[:-1]):
                    continue
                file_entries.append((info, parts))

            if not file_entries:
                raise RepoImportError("ZIP archive contains no extractable source files.")

            # Strip single common root folder (common in GitHub zipballs & Windows zips)
            first_segments = {p[0] for _, p in file_entries if len(p) >= 2}
            has_root_file = any(len(p) == 1 for _, p in file_entries)
            strip_root = (not has_root_file) and len(first_segments) == 1

            for info, parts in file_entries:
                rel_parts = parts[1:] if strip_root else parts
                if not rel_parts or any(seg in SKIP_DIRS for seg in rel_parts):
                    continue

                files_extracted += 1
                if files_extracted > limits["max_files"]:
                    raise RepoImportError(f"ZIP exceeds maximum file count ({limits['max_files']}).")

                if info.file_size > limits["max_single_file_bytes"]:
                    raise RepoImportError("ZIP contains a single file exceeding the 50 MB limit.")
                if info.file_size > 10240:
                    if info.compress_size == 0 or (info.file_size / info.compress_size) > 100:
                        raise RepoImportError("Suspicious ZIP compression ratio detected (blocked).")

                target = (dest_resolved / Path(*rel_parts)).resolve()
                try:
                    target.relative_to(dest_resolved)
                except ValueError as exc:
                    raise RepoImportError("ZIP entry escapes destination directory (blocked).") from exc

                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src, open(target, "wb") as out:
                    while True:
                        chunk = src.read(65536)
                        if not chunk:
                            break
                        total_bytes += len(chunk)
                        if total_bytes > limits["max_extract_bytes"]:
                            raise RepoImportError(
                                f"Extracted size exceeds maximum limit ({limits['max_extract_mb']} MB)."
                            )
                        out.write(chunk)
                os.chmod(target, 0o644)

        if files_extracted == 0:
            raise RepoImportError("No source files remained after filtering ignored folders.")

        # Ensure readable permissions across all dirs for worker (cap_drop: ALL)
        for root, dirs, _ in os.walk(dest_resolved):
            os.chmod(root, 0o755)
            for d in dirs:
                os.chmod(os.path.join(root, d), 0o755)

        return {"files_extracted": files_extracted, "extracted_bytes": total_bytes}
    except RepoImportError:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise
    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise RepoImportError(f"Failed to extract ZIP archive: {exc}") from exc


def fetch_github_zipball(
    *,
    owner: str,
    repo: str,
    ref: str | None,
    token: str | None,
    dest_zip: Path,
) -> dict[str, Any]:
    limits = get_limits()
    base_headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "IronGuard-Ai",
    }
    auth_headers = dict(base_headers)
    clean_token = (token or "").strip()
    if clean_token:
        auth_headers["Authorization"] = f"Bearer {clean_token}"

    timeout = httpx.Timeout(25.0, read=120.0)
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        meta_url = f"https://api.github.com/repos/{owner}/{repo}"
        try:
            meta_resp = client.get(meta_url, headers=auth_headers)
        except httpx.HTTPError as exc:
            raise RepoImportError(f"Failed to reach GitHub API: {exc}", status_code=502) from exc

        if meta_resp.status_code == 401:
            raise RepoImportError("GitHub authentication failed (invalid token).", status_code=401)
        if meta_resp.status_code == 403:
            raise RepoImportError(
                "GitHub API rate limit reached or access denied. Provide a GitHub token.", status_code=403
            )
        if meta_resp.status_code == 404:
            raise RepoImportError(
                f"Repository '{owner}/{repo}' not found (if private, provide a GitHub token).", status_code=404
            )
        if meta_resp.status_code >= 400:
            raise RepoImportError(f"GitHub API returned HTTP {meta_resp.status_code}.", status_code=502)

        meta = meta_resp.json()
        default_branch = str(meta.get("default_branch") or "main")
        repo_size_kb = int(meta.get("size") or 0)
        if repo_size_kb > limits["max_extract_mb"] * 1024 * 3:
            raise RepoImportError(
                f"Repository looks too large (~{repo_size_kb // 1024} MB) for the configured limit."
            )

        target_ref = ref or default_branch
        cur_url = f"https://api.github.com/repos/{owner}/{repo}/zipball/{quote(target_ref, safe='/')}"

        for _ in range(6):
            parsed = urlparse(cur_url)
            if parsed.scheme != "https" or not _is_allowed_github_host(parsed.hostname):
                raise RepoImportError("Blocked redirect to an untrusted host.", status_code=502)

            req_headers = auth_headers if (parsed.hostname or "").lower() == "api.github.com" else base_headers
            try:
                with client.stream("GET", cur_url, headers=req_headers) as resp:
                    if resp.is_redirect:
                        loc = resp.headers.get("location")
                        if not loc:
                            raise RepoImportError("GitHub redirect missing Location header.", status_code=502)
                        cur_url = urljoin(cur_url, loc)
                        continue

                    if resp.status_code == 404:
                        raise RepoImportError(
                            f"Branch/tag/commit '{target_ref}' not found in {owner}/{repo}.", status_code=404
                        )
                    if resp.status_code == 401:
                        raise RepoImportError("GitHub token rejected while downloading archive.", status_code=401)
                    if resp.status_code == 403:
                        raise RepoImportError("GitHub denied archive download or rate limit exceeded.", status_code=403)
                    if resp.status_code >= 400:
                        raise RepoImportError(f"GitHub zipball HTTP {resp.status_code}.", status_code=502)

                    downloaded = 0
                    with open(dest_zip, "wb") as out:
                        for chunk in resp.iter_bytes(chunk_size=65536):
                            downloaded += len(chunk)
                            if downloaded > limits["max_upload_bytes"]:
                                raise RepoImportError(
                                    f"GitHub archive exceeds {limits['max_upload_mb']} MB download limit."
                                )
                            out.write(chunk)
                    return {
                        "owner": owner,
                        "repo": repo,
                        "ref": target_ref,
                        "private": bool(meta.get("private")),
                        "downloaded_bytes": downloaded,
                    }
            except httpx.HTTPError as exc:
                raise RepoImportError(f"Error downloading GitHub archive: {exc}", status_code=502) from exc

        raise RepoImportError("Too many redirects while downloading from GitHub.", status_code=502)
