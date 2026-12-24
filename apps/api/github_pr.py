from __future__ import annotations

import base64
import json
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

import httpx
import jwt

GITHUB_API_BASE = "https://api.github.com"
ALLOWED_GITHUB_HOSTS = {"github.com", "www.github.com"}
SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
BLOCKED_PATH_PREFIXES = (".github/workflows/", ".git/")

SECRET_REDACT_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.DOTALL),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,})\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
)


class GitHubPRError(Exception):
    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass
class DiffHunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    entries: list[tuple[str, str]] = field(default_factory=list)
    old_has_nl: bool = True
    new_has_nl: bool = True


@dataclass
class FilePatch:
    old_path: str | None
    new_path: str | None
    is_new: bool = False
    is_delete: bool = False
    hunks: list[DiffHunk] = field(default_factory=list)

    @property
    def target_path(self) -> str:
        path = self.new_path or self.old_path or ""
        return validate_repo_path(path)


def redact_secrets(text: str) -> str:
    out = text or ""
    for pat in SECRET_REDACT_PATTERNS:
        out = pat.sub("<REDACTED>", out)
    return out


def validate_repo_path(raw_path: str) -> str:
    p = (raw_path or "").strip().replace("\\", "/")
    if not p or "\x00" in p:
        raise GitHubPRError(f"Invalid patch file path: {raw_path!r}", 400)
    if p.startswith("/") or re.match(r"^[A-Za-z]:", p):
        raise GitHubPRError(f"Absolute path blocked in patch: {raw_path!r}", 400)
    while p.startswith("./"):
        p = p[2:]
    parts = [part for part in p.split("/") if part]
    if not parts or any(part in (".", "..") for part in parts):
        raise GitHubPRError(f"Unsafe relative path blocked in patch: {raw_path!r}", 400)
    norm = "/".join(parts)
    low = norm.lower()
    if low == ".git" or low == ".github/workflows" or any(low.startswith(pref) for pref in BLOCKED_PATH_PREFIXES):
        raise GitHubPRError(f"Protected path blocked for safety: {norm}", 400)
    return norm


def parse_github_repo_url(repo_url: str) -> tuple[str, str]:
    raw = (repo_url or "").strip()
    if not raw:
        raise GitHubPRError("Repository URL is required.", 400)
    if re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", raw):
        owner, repo = raw.split("/", 1)
    else:
        parsed = urlparse(raw)
        if parsed.scheme not in ("http", "https") or (parsed.hostname or "").lower() not in ALLOWED_GITHUB_HOSTS:
            raise GitHubPRError("repo_url must be a valid https://github.com/OWNER/REPO URL.", 400)
        parts = [p for p in parsed.path.split("/") if p]
        if len(parts) < 2:
            raise GitHubPRError("repo_url must include both owner and repository name.", 400)
        owner, repo = parts[0], parts[1]
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not SAFE_SEGMENT_RE.match(owner) or not SAFE_SEGMENT_RE.match(repo):
        raise GitHubPRError("Invalid GitHub owner or repository name.", 400)
    if owner in (".", "..") or repo in (".", ".."):
        raise GitHubPRError("Invalid GitHub owner or repository name.", 400)
    return owner, repo


def _strip_diff_prefix(raw: str, side: str) -> str | None:
    s = raw.strip().split("\t", 1)[0].strip()
    if s.startswith('"') and s.endswith('"') and len(s) >= 2:
        s = s[1:-1]
    if s == "/dev/null":
        return None
    if s.startswith(f"{side}/"):
        return s[2:]
    return s


def parse_unified_diff(patch_text: str) -> list[FilePatch]:
    lines = (patch_text or "").split("\n")
    patches: list[FilePatch] = []
    i = 0
    n = len(lines)

    while i < n:
        ln = lines[i].rstrip("\r")
        if not (ln.startswith("diff --git ") or ln.startswith("--- ")):
            i += 1
            continue

        old_path: str | None = None
        new_path: str | None = None
        is_new = False
        is_delete = False
        is_rename = False

        if ln.startswith("diff --git "):
            i += 1
            while i < n:
                cur = lines[i].rstrip("\r")
                if cur.startswith("--- ") or cur.startswith("diff --git "):
                    break
                if cur.startswith("new file mode"):
                    is_new = True
                elif cur.startswith("deleted file mode"):
                    is_delete = True
                elif cur.startswith("rename from ") or cur.startswith("rename to "):
                    is_rename = True
                elif cur.startswith("GIT binary patch") or cur.startswith("Binary files "):
                    raise GitHubPRError("Binary patches are not supported for automated PRs.", 400)
                i += 1
            if i < n and lines[i].rstrip("\r").startswith("diff --git "):
                if is_rename:
                    raise GitHubPRError("File rename patches require manual review.", 400)
                continue

        if is_rename:
            raise GitHubPRError("File rename patches require manual review.", 400)

        if i < n and lines[i].rstrip("\r").startswith("--- "):
            old_path = _strip_diff_prefix(lines[i].rstrip("\r")[4:], "a")
            i += 1
            if i >= n or not lines[i].rstrip("\r").startswith("+++ "):
                raise GitHubPRError("Malformed unified diff: missing '+++' header.", 400)
            new_path = _strip_diff_prefix(lines[i].rstrip("\r")[4:], "b")
            i += 1
        else:
            continue

        if old_path is None and new_path is not None:
            is_new = True
        if new_path is None and old_path is not None:
            is_delete = True
        if is_delete:
            raise GitHubPRError(f"Deletion patch blocked for safety: {old_path}", 400)
        if old_path and new_path and validate_repo_path(old_path) != validate_repo_path(new_path):
            raise GitHubPRError(f"Rename patch requires manual review: {old_path} -> {new_path}", 400)

        fp = FilePatch(old_path=old_path, new_path=new_path, is_new=is_new, is_delete=is_delete)
        _ = fp.target_path  # validate immediately

        while i < n:
            hdr = lines[i].rstrip("\r")
            if hdr.startswith("diff --git ") or hdr.startswith("--- "):
                break
            m = HUNK_HEADER_RE.match(hdr)
            if not m:
                if hdr == "" or hdr.startswith("\\ "):
                    i += 1
                    continue
                raise GitHubPRError(f"Unexpected line in patch for {fp.target_path}: {hdr[:120]}", 400)

            old_start = int(m.group(1))
            old_count = int(m.group(2)) if m.group(2) is not None else 1
            new_start = int(m.group(3))
            new_count = int(m.group(4)) if m.group(4) is not None else 1
            hunk = DiffHunk(old_start=old_start, old_count=old_count, new_start=new_start, new_count=new_count)
            i += 1

            seen_old = 0
            seen_new = 0
            prev_tag: str | None = None

            while i < n:
                raw_ln = lines[i].rstrip("\r")
                if raw_ln.startswith("\\ "):
                    if prev_tag == "-":
                        hunk.old_has_nl = False
                    elif prev_tag == "+":
                        hunk.new_has_nl = False
                    elif prev_tag == " ":
                        hunk.old_has_nl = False
                        hunk.new_has_nl = False
                    i += 1
                    continue
                if seen_old >= old_count and seen_new >= new_count:
                    break
                if raw_ln == "":
                    tag, content = " ", ""
                else:
                    tag, content = raw_ln[0], raw_ln[1:]
                if tag == " ":
                    seen_old += 1
                    seen_new += 1
                elif tag == "-":
                    seen_old += 1
                elif tag == "+":
                    seen_new += 1
                else:
                    raise GitHubPRError(
                        f"Malformed hunk line in {fp.target_path} (expected ' ', '+', '-'): {raw_ln[:80]}",
                        400,
                    )
                hunk.entries.append((tag, content))
                prev_tag = tag
                i += 1

            if seen_old != old_count or seen_new != new_count:
                raise GitHubPRError(
                    f"Hunk line count mismatch in {fp.target_path}: "
                    f"expected (-{old_count}, +{new_count}), got (-{seen_old}, +{seen_new}).",
                    400,
                )
            fp.hunks.append(hunk)

        if fp.hunks:
            patches.append(fp)

    return patches


def _find_hunk_index(lines: list[str], old_lines: list[str], expected_idx: int) -> int:
    count = len(old_lines)
    if count == 0:
        return max(0, min(len(lines), expected_idx))
    if 0 <= expected_idx <= len(lines) - count and lines[expected_idx : expected_idx + count] == old_lines:
        return expected_idx
    # Safe unique-match fallback within +/-50 lines if branch shifted slightly
    lo = max(0, expected_idx - 50)
    hi = min(len(lines) - count, expected_idx + 50)
    hits = [pos for pos in range(lo, hi + 1) if lines[pos : pos + count] == old_lines]
    if len(hits) == 1:
        return hits[0]
    raise GitHubPRError(
        f"Patch hunk mismatch around line {expected_idx + 1} (matches found: {len(hits)}). "
        "The target branch may have changed since this scan.",
        409,
    )


def apply_file_patch(original_text: str, fp: FilePatch) -> str:
    if fp.is_new:
        if original_text:
            raise GitHubPRError(f"Cannot create {fp.target_path}: file already exists on target branch.", 409)
        if len(fp.hunks) != 1:
            raise GitHubPRError(f"New file patch must contain exactly one hunk: {fp.target_path}", 400)
        h = fp.hunks[0]
        new_lines = [txt for tag, txt in h.entries if tag in (" ", "+")]
        return ("\n".join(new_lines) + ("\n" if (new_lines and h.new_has_nl) else ""))

    had_trailing_nl = original_text.endswith("\n")
    eol = "\r\n" if "\r\n" in original_text else "\n"
    normalized = original_text.replace("\r\n", "\n")
    if normalized == "":
        lines: list[str] = []
    else:
        lines = normalized.split("\n")
        if had_trailing_nl:
            lines.pop()

    ends_with_nl = had_trailing_nl
    offset = 0

    for h in fp.hunks:
        old_lines = [txt for tag, txt in h.entries if tag in (" ", "-")]
        new_lines = [txt for tag, txt in h.entries if tag in (" ", "+")]
        expected_idx = max(0, h.old_start - 1 + offset)
        idx = _find_hunk_index(lines, old_lines, expected_idx)
        touches_eof = (idx + len(old_lines)) == len(lines)
        lines[idx : idx + len(old_lines)] = new_lines
        if touches_eof:
            if not h.new_has_nl:
                ends_with_nl = False
            elif any(tag == "+" for tag, _ in h.entries) and not h.old_has_nl:
                ends_with_nl = True
            elif any(tag == "+" for tag, _ in h.entries):
                ends_with_nl = True
        offset = (idx - (h.old_start - 1)) + (len(new_lines) - len(old_lines))

    if not lines:
        return ""
    return eol.join(lines) + (eol if ends_with_nl else "")


def is_github_app_configured() -> bool:
    app_id = os.getenv("GITHUB_APP_ID", "").strip()
    key_path = os.getenv("GITHUB_PRIVATE_KEY_PATH", "").strip()
    return bool(app_id and key_path and Path(key_path).is_file())


def build_app_jwt() -> str:
    app_id = os.getenv("GITHUB_APP_ID", "").strip()
    key_path = os.getenv("GITHUB_PRIVATE_KEY_PATH", "").strip()
    if not app_id or not key_path:
        raise GitHubPRError("GitHub App is not configured (GITHUB_APP_ID / GITHUB_PRIVATE_KEY_PATH).", 503)
    pem_file = Path(key_path)
    if not pem_file.is_file():
        raise GitHubPRError("GitHub App private key file not found inside container.", 503)
    private_key = pem_file.read_text(encoding="utf-8")
    now = int(time.time())
    payload = {"iat": now - 60, "exp": now + 540, "iss": app_id}
    return jwt.encode(payload, private_key, algorithm="RS256")


def _gh_headers(token: str) -> dict[str, str]:
    return {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "IronGuard-AI-App",
    }


def _raise_gh_error(resp: httpx.Response, context: str) -> None:
    try:
        data = resp.json()
        msg = data.get("message") or resp.text[:240]
    except Exception:
        msg = resp.text[:240]
    safe_msg = redact_secrets(str(msg))
    code = resp.status_code
    if code in (401, 403):
        raise GitHubPRError(f"GitHub permission error ({context}, HTTP {code}): {safe_msg}", code)
    if code == 404:
        raise GitHubPRError(f"GitHub resource not found ({context}, HTTP 404): {safe_msg}", 404)
    if code in (301, 302, 307, 308):
        raise GitHubPRError(f"GitHub repository URL redirected ({context}, HTTP {code}). Check if renamed.", 400)
    raise GitHubPRError(f"GitHub API error ({context}, HTTP {code}): {safe_msg}", 502 if code >= 500 else code)


def resolve_auth_token(
    *,
    owner: str,
    repo: str,
    user_token: str | None,
    auth_mode: str = "auto",
) -> tuple[str, str, int | None]:
    """Return (bearer_token, resolved_mode, installation_id). Never logs or persists tokens."""
    clean_user = (user_token or "").strip() or None
    mode = (auth_mode or "auto").strip().lower()
    if mode not in ("auto", "token", "app"):
        raise GitHubPRError("auth_mode must be one of: auto, token, app.", 400)

    if mode == "token":
        if not clean_user:
            raise GitHubPRError("github_token is required when auth_mode='token'.", 400)
        return clean_user, "token", None

    if mode == "auto" and clean_user:
        return clean_user, "token", None

    # App installation flow
    if not is_github_app_configured():
        raise GitHubPRError(
            "GitHub App is not configured and no github_token was provided.",
            400,
        )
    app_jwt = build_app_jwt()
    with httpx.Client(base_url=GITHUB_API_BASE, timeout=25.0, follow_redirects=False) as client:
        inst_resp = client.get(f"/repos/{owner}/{repo}/installation", headers=_gh_headers(app_jwt))
        if inst_resp.status_code == 404:
            slug = os.getenv("GITHUB_APP_SLUG", "ironguard-ai").strip()
            raise GitHubPRError(
                f"IronGuard-AI App is not installed on {owner}/{repo}. "
                f"Install it at https://github.com/apps/{slug} or pass github_token in the request.",
                404,
            )
        if inst_resp.status_code >= 300:
            _raise_gh_error(inst_resp, "lookup installation")
        installation_id = int(inst_resp.json()["id"])

        tok_resp = client.post(
            f"/app/installations/{installation_id}/access_tokens",
            headers=_gh_headers(app_jwt),
        )
        if tok_resp.status_code >= 300:
            _raise_gh_error(tok_resp, "create installation token")
        inst_token = str(tok_resp.json()["token"])
        return inst_token, "app", installation_id


def collect_manual_items(report_json: dict[str, Any] | None, coverage_warnings: list[Any] | None) -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    rep = report_json if isinstance(report_json, dict) else {}

    for x in rep.get("manual_only_items") or []:
        if not isinstance(x, dict):
            continue
        items.append(
            {
                "category": "Manual / Policy",
                "target": redact_secrets(str(x.get("file_path") or x.get("location") or "-"))[:160],
                "rule": redact_secrets(str(x.get("rule_id") or "-"))[:120],
                "detail": redact_secrets(str(x.get("reason") or x.get("message") or "Requires manual remediation"))[:220],
            }
        )

    for x in rep.get("skipped_items") or []:
        if not isinstance(x, dict):
            continue
        items.append(
            {
                "category": "Skipped (Safety)",
                "target": redact_secrets(str(x.get("file_path") or x.get("location") or "-"))[:160],
                "rule": redact_secrets(str(x.get("rule_id") or x.get("fingerprint") or "-"))[:120],
                "detail": redact_secrets(str(x.get("reason") or "Skipped to avoid breaking changes"))[:220],
            }
        )

    ok_statuses = {"verified", "security_only_verified", "applied", "ready_to_apply"}
    for fr in rep.get("file_results") or []:
        if not isinstance(fr, dict):
            continue
        st = str(fr.get("status") or "").lower()
        fpath = redact_secrets(str(fr.get("file_path") or "-"))[:160]
        if st and st not in ok_statuses:
            items.append(
                {
                    "category": f"Review ({st})",
                    "target": fpath,
                    "rule": redact_secrets(str(fr.get("security_tool") or "-"))[:80],
                    "detail": redact_secrets(str(fr.get("error") or "Automated verification did not finish cleanly"))[:220],
                }
            )
        for sf in fr.get("skipped_fingerprints") or []:
            items.append(
                {
                    "category": "Skipped Fingerprint",
                    "target": fpath,
                    "rule": redact_secrets(str(sf))[:120],
                    "detail": "Kept unchanged by remediator safety guard.",
                }
            )

    for w in coverage_warnings or []:
        if not isinstance(w, dict):
            continue
        items.append(
            {
                "category": f"Coverage ({w.get('type') or 'warning'})",
                "target": redact_secrets(str(w.get("path") or w.get("stage") or "-"))[:160],
                "rule": redact_secrets(str(w.get("stage") or "-"))[:80],
                "detail": redact_secrets(str(w.get("message") or "Scan coverage incomplete; review manually."))[:220],
            }
        )

    # Deduplicate cleanly while preserving order
    seen: set[tuple[str, str, str]] = set()
    deduped: list[dict[str, str]] = []
    for it in items:
        key = (it["category"], it["target"], it["rule"])
        if key not in seen:
            seen.add(key)
            deduped.append(it)
    return deduped


def _md_cell(val: str) -> str:
    return val.replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


def _build_pr_body(
    *,
    remediation_id: str,
    files_changed: list[str],
    is_private: bool,
    issue_url: str | None,
    manual_count: int,
) -> str:
    file_bullets = "\n".join(f"- `{p}`" for p in files_changed[:50])
    lines = [
        "### Automated Security Fix by IronGuard-AI",
        "",
        f"Remediation ID: `{remediation_id}`",
        "",
        "**Modified files:**",
        file_bullets,
        "",
        "- Please review the diff and run your test suite / CI checks before merging.",
        "- Unfixed or manual-only items are **not** changed automatically in this PR to prevent breaking changes.",
    ]
    if is_private and issue_url:
        lines.extend(["", f"Manual follow-up & protection checklist: {issue_url}"])
    elif not is_private and manual_count > 0:
        lines.extend(
            [
                "",
                f"> Note: {manual_count} additional manual review item(s) were detected and kept private in the IronGuard dashboard (not disclosed on this public repository).",
            ]
        )
    return "\n".join(lines)


def _build_issue_body(
    *,
    project_id: str,
    remediation_id: str,
    pr_url: str | None,
    manual_items: list[dict[str, str]],
    is_private: bool,
) -> str:
    marker = f"<!-- ironguard-security-report:{project_id} -->"
    if not is_private:
        return "\n".join(
            [
                marker,
                "### IronGuard-AI Security Review Notice",
                "",
                "A security scan completed with manual follow-up recommendations.",
                "Specific file paths and vulnerability details are intentionally **omitted** because this repository is public.",
                "",
                f"- Remediation ID: `{remediation_id}`",
                f"- Items requiring private review: **{len(manual_items)}**",
                *(["- Related PR: " + pr_url] if pr_url else []),
                "",
                "Please open your private IronGuard-AI dashboard to inspect the full report.",
            ]
        )

    rows = [
        f"| {_md_cell(it['category'])} | `{_md_cell(it['target'])}` | `{_md_cell(it['rule'])}` | {_md_cell(it['detail'])} |"
        for it in manual_items[:80]
    ]
    extra = len(manual_items) - len(rows)
    lines = [
        marker,
        "### IronGuard-AI Manual Review & Protection Layer",
        "",
        "These items were **not** auto-patched (e.g., breaking major upgrades, no upstream fix, safety skips, or coverage warnings).",
        "",
        f"- Remediation ID: `{remediation_id}`",
        *(["- Automated PR: " + pr_url] if pr_url else []),
        "",
        "| Category | File / Target | Rule | Notes |",
        "| :--- | :--- | :--- | :--- |",
        *rows,
    ]
    if extra > 0:
        lines.append(f"\n_...and {extra} more item(s) inside the IronGuard-AI dashboard._")
    lines.extend(
        [
            "",
            "**Protection Reminders:**",
            "- Do not run `npm audit fix --force` on the main branch for major upgrades; test on a separate branch.",
            "- Rotate any potentially exposed secrets or credentials instead of only deleting them from HEAD.",
            "- Review any `PartialParsing` coverage warnings manually before releasing.",
        ]
    )
    return "\n".join(lines)


def _fetch_file_content(
    client: httpx.Client,
    *,
    owner: str,
    repo: str,
    path: str,
    ref_sha: str,
    headers: dict[str, str],
) -> tuple[str, str]:
    encoded = quote(path, safe="/")
    resp = client.get(f"/repos/{owner}/{repo}/contents/{encoded}", params={"ref": ref_sha}, headers=headers)
    if resp.status_code >= 300:
        _raise_gh_error(resp, f"fetch file {path}")
    data = resp.json()
    if isinstance(data, list) or data.get("type") != "file":
        raise GitHubPRError(f"Target path is not a regular file on GitHub: {path}", 409)
    mode = "100755" if data.get("mode") == "100755" else "100644"
    b64 = data.get("content")
    if b64:
        raw_bytes = base64.b64decode(b64)
    else:
        blob_sha = data.get("sha")
        if not blob_sha:
            raise GitHubPRError(f"Missing content/sha for {path}", 502)
        blob_resp = client.get(f"/repos/{owner}/{repo}/git/blobs/{blob_sha}", headers=headers)
        if blob_resp.status_code >= 300:
            _raise_gh_error(blob_resp, f"fetch blob {path}")
        blob_data = blob_resp.json()
        raw_bytes = base64.b64decode(blob_data.get("content") or "")
    if len(raw_bytes) > 5 * 1024 * 1024:
        raise GitHubPRError(f"File exceeds 5 MB limit for in-memory patching: {path}", 413)
    try:
        return raw_bytes.decode("utf-8"), mode
    except UnicodeDecodeError as exc:
        raise GitHubPRError(f"Non-UTF-8 file cannot be patched safely: {path}", 400) from exc


def _upsert_consolidated_issue(
    client: httpx.Client,
    *,
    owner: str,
    repo: str,
    project_id: str,
    remediation_id: str,
    pr_url: str | None,
    manual_items: list[dict[str, str]],
    is_private: bool,
    headers: dict[str, str],
) -> dict[str, Any]:
    marker = f"<!-- ironguard-security-report:{project_id} -->"
    title = (
        f"[IronGuard] Security Review & Manual Fixes ({len(manual_items)} items)"
        if is_private
        else "[IronGuard] Private Security Review Notice"
    )
    body = _build_issue_body(
        project_id=project_id,
        remediation_id=remediation_id,
        pr_url=pr_url,
        manual_items=manual_items,
        is_private=is_private,
    )

    existing_num: int | None = None
    list_resp = client.get(
        f"/repos/{owner}/{repo}/issues",
        params={"state": "open", "per_page": 100},
        headers=headers,
    )
    if list_resp.status_code == 200:
        for iss in list_resp.json() or []:
            if "pull_request" in iss:
                continue
            if marker in str(iss.get("body") or ""):
                existing_num = int(iss["number"])
                break

    if existing_num is not None:
        upd = client.patch(
            f"/repos/{owner}/{repo}/issues/{existing_num}",
            json={"title": title, "body": body},
            headers=headers,
        )
        if upd.status_code >= 300:
            _raise_gh_error(upd, "update issue")
        d = upd.json()
        return {"issue_url": d["html_url"], "issue_number": int(d["number"]), "issue_status": "updated"}

    created = client.post(
        f"/repos/{owner}/{repo}/issues",
        json={"title": title, "body": body},
        headers=headers,
    )
    if created.status_code >= 300:
        _raise_gh_error(created, "create issue")
    d = created.json()
    return {"issue_url": d["html_url"], "issue_number": int(d["number"]), "issue_status": "open"}


def create_pr_and_issue(
    *,
    repo_url: str,
    project_id: str,
    remediation_id: str,
    patch_text: str | None,
    report_json: dict[str, Any] | None,
    coverage_warnings: list[Any] | None = None,
    base_branch: str | None = None,
    user_token: str | None = None,
    auth_mode: str = "auto",
    create_issue: bool = True,
    allow_public_issue_notice: bool = False,
    draft: bool = False,
) -> dict[str, Any]:
    owner, repo = parse_github_repo_url(repo_url)
    github_repo = f"{owner}/{repo}"
    token, resolved_mode, installation_id = resolve_auth_token(
        owner=owner,
        repo=repo,
        user_token=user_token,
        auth_mode=auth_mode,
    )
    headers = _gh_headers(token)
    manual_items = collect_manual_items(report_json, coverage_warnings)

    result: dict[str, Any] = {
        "github_repo": github_repo,
        "auth_mode": resolved_mode,
        "installation_id": installation_id,
        "is_private": None,
        "base_branch": None,
        "pr_url": None,
        "pr_number": None,
        "pr_status": "skipped_empty",
        "pr_branch": None,
        "pr_commit_sha": None,
        "files_changed": [],
        "issue_url": None,
        "issue_number": None,
        "issue_status": "skipped_disabled" if not create_issue else "skipped_empty",
        "issue_error": None,
    }

    with httpx.Client(base_url=GITHUB_API_BASE, timeout=30.0, follow_redirects=False) as client:
        # 1) Repo metadata (checks private vs public + default branch)
        repo_resp = client.get(f"/repos/{owner}/{repo}", headers=headers)
        if repo_resp.status_code >= 300:
            _raise_gh_error(repo_resp, "get repository")
        repo_info = repo_resp.json()
        is_private = bool(repo_info.get("private"))
        default_branch = str(repo_info.get("default_branch") or "main")
        result["is_private"] = is_private

        # 2) Resolve base branch
        target_branch = (base_branch or "").strip() or default_branch
        ref_resp = client.get(f"/repos/{owner}/{repo}/git/ref/heads/{quote(target_branch, safe='/')}", headers=headers)
        if ref_resp.status_code == 404 and target_branch != default_branch:
            target_branch = default_branch
            ref_resp = client.get(f"/repos/{owner}/{repo}/git/ref/heads/{quote(target_branch, safe='/')}", headers=headers)
        if ref_resp.status_code >= 300:
            _raise_gh_error(ref_resp, f"resolve branch {target_branch}")
        base_commit_sha = str(ref_resp.json()["object"]["sha"])
        result["base_branch"] = target_branch

        # 3) Apply patch in memory and commit atomically (if patch exists)
        file_patches = parse_unified_diff(patch_text or "") if (patch_text or "").strip() else []
        if file_patches:
            commit_resp = client.get(f"/repos/{owner}/{repo}/git/commits/{base_commit_sha}", headers=headers)
            if commit_resp.status_code >= 300:
                _raise_gh_error(commit_resp, "get base commit")
            base_tree_sha = str(commit_resp.json()["tree"]["sha"])

            in_mem: dict[str, tuple[str, str]] = {}
            original_map: dict[str, str] = {}
            for fp in file_patches:
                rel_path = fp.target_path
                if rel_path not in in_mem:
                    if fp.is_new:
                        in_mem[rel_path] = ("", "100644")
                        original_map[rel_path] = ""
                    else:
                        content, mode = _fetch_file_content(
                            client,
                            owner=owner,
                            repo=repo,
                            path=rel_path,
                            ref_sha=base_commit_sha,
                            headers=headers,
                        )
                        in_mem[rel_path] = (content, mode)
                        original_map[rel_path] = content
                cur_text, cur_mode = in_mem[rel_path]
                in_mem[rel_path] = (apply_file_patch(cur_text, fp), cur_mode)

            tree_entries: list[dict[str, str]] = []
            files_changed: list[str] = []
            for rel_path, (new_text, mode) in in_mem.items():
                if new_text == original_map[rel_path]:
                    continue
                blob_resp = client.post(
                    f"/repos/{owner}/{repo}/git/blobs",
                    json={"content": new_text, "encoding": "utf-8"},
                    headers=headers,
                )
                if blob_resp.status_code >= 300:
                    _raise_gh_error(blob_resp, f"create blob {rel_path}")
                tree_entries.append(
                    {
                        "path": rel_path,
                        "mode": mode,
                        "type": "blob",
                        "sha": str(blob_resp.json()["sha"]),
                    }
                )
                files_changed.append(rel_path)

            if files_changed:
                tree_resp = client.post(
                    f"/repos/{owner}/{repo}/git/trees",
                    json={"base_tree": base_tree_sha, "tree": tree_entries},
                    headers=headers,
                )
                if tree_resp.status_code >= 300:
                    _raise_gh_error(tree_resp, "create tree")
                new_tree_sha = str(tree_resp.json()["sha"])

                commit_msg = f"fix(security): apply IronGuard-AI remediation {remediation_id[:8]}"
                new_commit_resp = client.post(
                    f"/repos/{owner}/{repo}/git/commits",
                    json={"message": commit_msg, "tree": new_tree_sha, "parents": [base_commit_sha]},
                    headers=headers,
                )
                if new_commit_resp.status_code >= 300:
                    _raise_gh_error(new_commit_resp, "create commit")
                new_commit_sha = str(new_commit_resp.json()["sha"])

                ts = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
                branch_name = f"ironguard/fix-{remediation_id[:8]}-{ts}"
                new_ref_resp = client.post(
                    f"/repos/{owner}/{repo}/git/refs",
                    json={"ref": f"refs/heads/{branch_name}", "sha": new_commit_sha},
                    headers=headers,
                )
                if new_ref_resp.status_code >= 300:
                    _raise_gh_error(new_ref_resp, "create branch")

                pr_title = f"fix(security): IronGuard-AI automated fixes ({len(files_changed)} file(s))"
                pr_body = _build_pr_body(
                    remediation_id=remediation_id,
                    files_changed=files_changed,
                    is_private=is_private,
                    issue_url=None,
                    manual_count=len(manual_items),
                )
                pr_resp = client.post(
                    f"/repos/{owner}/{repo}/pulls",
                    json={
                        "title": pr_title,
                        "head": branch_name,
                        "base": target_branch,
                        "body": pr_body,
                        "draft": draft,
                    },
                    headers=headers,
                )
                if pr_resp.status_code >= 300:
                    _raise_gh_error(pr_resp, "create pull request")
                pr_data = pr_resp.json()
                result["pr_url"] = pr_data["html_url"]
                result["pr_number"] = int(pr_data["number"])
                result["pr_status"] = "open"
                result["pr_branch"] = branch_name
                result["pr_commit_sha"] = new_commit_sha
                result["files_changed"] = files_changed

        # 4) Consolidated Issue (respecting public-repo safety!)
        if create_issue and manual_items:
            if not is_private and not allow_public_issue_notice:
                result["issue_status"] = "skipped_public"
            else:
                try:
                    iss_res = _upsert_consolidated_issue(
                        client,
                        owner=owner,
                        repo=repo,
                        project_id=project_id,
                        remediation_id=remediation_id,
                        pr_url=result["pr_url"],
                        manual_items=manual_items,
                        is_private=is_private,
                        headers=headers,
                    )
                    result.update(iss_res)
                except GitHubPRError as exc:
                    result["issue_status"] = "failed"
                    result["issue_error"] = str(exc)

        # 5) Back-link Issue URL into PR description on private repos
        if result["pr_number"] and result["issue_url"] and is_private:
            updated_body = _build_pr_body(
                remediation_id=remediation_id,
                files_changed=result["files_changed"],
                is_private=True,
                issue_url=result["issue_url"],
                manual_count=len(manual_items),
            )
            client.patch(
                f"/repos/{owner}/{repo}/pulls/{result['pr_number']}",
                json={"body": updated_body},
                headers=headers,
            )

    return result