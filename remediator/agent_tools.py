from __future__ import annotations

import fnmatch
import json
import os
import re
import time
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import Any

from .agent_guards import AgentEvent, Condenser, StuckDetector, ToolOutcome
from .context_slicer import detect_language, redact_secrets, restore_redacted
from .patch_schema import _detect_eol, extract_json_object, find_closest_snippet, make_unified_diff
from .policy import BINARY_OR_UNSUPPORTED_EXTS, is_sensitive_file, normalize_rel_path
from .prompts import AGENT_SYSTEM_PROMPT
from .verifiers import audit_patch_safety, verify_file

IGNORED_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    "dist",
    "build",
    "target",
    "coverage",
    ".ironguard_backups",
    ".backups",
    ".pytest_cache",
    ".mypy_cache",
}

ALL_TOOLS = (
    "list_files",
    "read_file",
    "grep_search",
    "edit_file",
    "skip_finding",
    "verify_sandbox",
)
PLAN_TOOLS = {"list_files", "read_file", "grep_search", "skip_finding"}
EXPLORE_TOOLS = {"list_files", "read_file", "grep_search"}

_SUPPRESSION_RE = re.compile(
    r"(?i)(?:#\s*(?:nosemgrep|nosec|noqa)\b|//\s*(?:eslint-disable|nolint)\b|/\*\s*eslint-disable\b|@ts-ignore\b|@ts-expect-error\b)"
)
_REDACTION_TOKEN_RE = re.compile(r"\[\[?[A-Z0-9_]*REDACTED[A-Z0-9_:-]*\]\]?|<REDACTED[^>]*>")


def _normalize_subdir(raw: Any) -> str | None:
    s = str(raw if raw is not None else ".").strip().replace("\\", "/")
    if s in ("", ".", "./"):
        return "."
    return normalize_rel_path(s)


def _is_blocked_file(rel_path: str) -> str | None:
    if is_sensitive_file(rel_path):
        return f"Blocked sensitive file: {rel_path}"
    ext = PurePosixPath(rel_path).suffix.lower()
    if ext in BINARY_OR_UNSUPPORTED_EXTS:
        return f"Blocked binary/unsupported file ({BINARY_OR_UNSUPPORTED_EXTS[ext]}): {rel_path}"
    parts = PurePosixPath(rel_path).parts
    if any(p in IGNORED_DIRS for p in parts[:-1]):
        return f"Blocked ignored directory path: {rel_path}"
    return None


def _added_lines_have_suppression(search_text: str, replace_text: str) -> bool:
    old_set = {ln.strip() for ln in search_text.splitlines()}
    for ln in replace_text.splitlines():
        st = ln.strip()
        if st and st not in old_set and _SUPPRESSION_RE.search(ln):
            return True
    return False


def _apply_unique_search_replace(original_text: str, search_text: str, replace_text: str) -> tuple[str | None, str, str]:
    """Return (patched_text_or_none, match_mode, error_msg) while preserving original EOL."""
    if not search_text:
        return None, "empty", "search block must be non-empty."
    if search_text == replace_text:
        return None, "noop", "replace block is identical to search block."

    orig_eol = _detect_eol(original_text)
    search_lf = search_text.replace("\r\n", "\n").replace("\r", "\n")
    replace_lf = replace_text.replace("\r\n", "\n").replace("\r", "\n")

    # 1) Exact splice using original EOL (preserves untouched bytes even in mixed-EOL files)
    search_eol = search_lf.replace("\n", orig_eol)
    replace_eol = replace_lf.replace("\n", orig_eol)
    exact_cnt = original_text.count(search_eol)
    if exact_cnt == 1:
        return original_text.replace(search_eol, replace_eol, 1), "exact", ""
    if exact_cnt > 1:
        return None, "ambiguous", f"search block matched {exact_cnt} locations; add surrounding context lines to make it unique."

    # 2) LF-normalized exact match fallback
    orig_lf = original_text.replace("\r\n", "\n").replace("\r", "\n")
    lf_cnt = orig_lf.count(search_lf)
    if lf_cnt == 1:
        patched_lf = orig_lf.replace(search_lf, replace_lf, 1)
        is_pure_crlf = ("\r\n" in original_text) and ("\n" not in original_text.replace("\r\n", ""))
        out = patched_lf.replace("\n", "\r\n") if is_pure_crlf else patched_lf
        return out, "eol_normalized", ""
    if lf_cnt > 1:
        return None, "ambiguous", f"search block matched {lf_cnt} locations; add surrounding context lines to make it unique."

    # 3) Line-level rstrip unique match fallback
    orig_lines = orig_lf.splitlines(keepends=True)
    needle_lines = [ln.rstrip() for ln in search_lf.split("\n")]
    if needle_lines and needle_lines[-1] == "" and search_lf.endswith("\n"):
        needle_lines = needle_lines[:-1]
    n_len = len(needle_lines)
    matches: list[int] = []
    if n_len > 0 and n_len <= len(orig_lines):
        stripped_orig = [ln.rstrip("\r\n").rstrip() for ln in orig_lines]
        for idx in range(0, len(stripped_orig) - n_len + 1):
            if stripped_orig[idx : idx + n_len] == needle_lines:
                matches.append(idx)
    if len(matches) == 1:
        idx = matches[0]
        trailing_eol = "\n" if orig_lines[idx + n_len - 1].endswith("\n") else ""
        repl_body = replace_lf
        if trailing_eol and not repl_body.endswith("\n"):
            repl_body += "\n"
        elif not trailing_eol and repl_body.endswith("\n"):
            repl_body = repl_body[:-1]
        prefix = "".join(orig_lines[:idx])
        suffix = "".join(orig_lines[idx + n_len :])
        patched_lf = prefix + repl_body + suffix
        is_pure_crlf = ("\r\n" in original_text) and ("\n" not in original_text.replace("\r\n", ""))
        out = patched_lf.replace("\n", "\r\n") if is_pure_crlf else patched_lf
        return out, "rstrip_unique", ""
    if len(matches) > 1:
        return None, "ambiguous", f"search block matched {len(matches)} locations (ignoring trailing spaces); add more context."

    closest = find_closest_snippet(orig_lf, search_lf, context=3, include_line_numbers=False)
    hint = f"\nClosest snippet in file:\n{closest[:1200]}" if closest else ""
    return None, "not_found", f"search block was not found verbatim in file.{hint}"


def _finding_action_hint(rule_id: str) -> str:
    r = (rule_id or "").strip().lower()
    short = r.split(".")[-1]
    if short in {"b606", "b607"}:
        return "skip_finding if trusted self-exec guard (os.exec*(sys.executable,...))"
    if short == "b104":
        return "edit_file: os.getenv('HOST', '127.0.0.1') with no 0.0.0.0 fallback"
    if short == "b110":
        return "edit_file: keep try/except & calls, replace pass with logger.debug(..., exc_info=True)"
    if "wildcard-cors" in r:
        return "edit_file: env var defaulting to frontend origin(s) in project_topology"
    if "detect-non-literal-regexp" in r:
        return "edit_file: escape input or use plain string search/slice"
    if "path-join-resolve-traversal" in r:
        return "edit_file: validate normalized path stays under base dir (or skip if already guarded)"
    return "edit_file (minimal safe fix) or skip_finding with clear reason"


class AgentWorkspace:
    """Typed 6-tool execution engine with PLAN->ACT gating, Pre/Post hooks, and sandbox isolation."""

    def __init__(
        self,
        *,
        sandbox: Any,
        primary_file: str,
        language: str,
        target_findings: list[dict[str, Any]],
        allowed_write_files: set[str] | None = None,
        required_tools: set[str] | None = None,
        baseline_issues: list[dict[str, Any]] | None = None,
        project_map: dict[str, Any] | None = None,
        run_security_verify: bool = True,
        verify_fn: Callable[..., Any] | None = None,
        audit_fn: Callable[..., tuple[list[str], list[str]]] | None = None,
        pre_hooks: list[Callable[[str, dict[str, Any], AgentWorkspace], str | None]] | None = None,
        post_hooks: list[Callable[[str, dict[str, Any], ToolOutcome, AgentWorkspace], None]] | None = None,
    ) -> None:
        self.sandbox = sandbox
        self.repo_root = Path(sandbox.repo_root).resolve()
        self.primary_file = normalize_rel_path(primary_file) or primary_file
        self.language = language or detect_language(self.primary_file)
        self.target_findings = list(target_findings)
        self.target_fingerprints = {
            str(f.get("fingerprint") or "").strip()
            for f in self.target_findings
            if isinstance(f, dict) and str(f.get("fingerprint") or "").strip()
        }
        self.target_rule_ids = {
            str(f.get("rule_id") or "").strip()
            for f in self.target_findings
            if isinstance(f, dict) and str(f.get("rule_id") or "").strip()
        }
        raw_writes = allowed_write_files if allowed_write_files is not None else {self.primary_file}
        self.allowed_write_files = {p for p in (normalize_rel_path(x) for x in raw_writes) if p}
        self.required_tools = set(required_tools or set())
        self.baseline_issues = list(baseline_issues) if baseline_issues is not None else None
        self.project_map = project_map
        self.run_security_verify = run_security_verify
        self._verify_fn = verify_fn or verify_file
        self._audit_fn = audit_fn or audit_patch_safety
        self._pre_hooks = list(pre_hooks or [])
        self._post_hooks = list(post_hooks or [])

        self.phase: str = "PLAN"
        self.plan_summary: str = ""
        self.explore_count: int = 0
        self._redundant_enter_act: int = 0
        self.skipped_fingerprints: dict[str, str] = {}
        self.redaction_maps: dict[str, dict[str, str]] = {}
        self.original_texts: dict[str, str] = {}
        self.edited_files: set[str] = set()
        self.has_unverified_edit: bool = False
        self.last_verify_ok: bool | None = None
        self.last_verify_result: Any = None
        self.last_safety_errors: list[str] = []
        self.last_safety_warnings: list[str] = []
        self.last_diff: str = ""
        self.stuck = StuckDetector()
        self.event_log: list[AgentEvent] = []
        self._step: int = 0

    def _log(
        self,
        *,
        kind: str,
        tool: str | None,
        args_summary: str,
        ok: bool,
        detail: str,
        elapsed_ms: int = 0,
    ) -> None:
        self.event_log.append(
            AgentEvent(
                step=self._step,
                phase=self.phase,
                kind=kind,
                tool=tool,
                args_summary=args_summary[:240],
                ok=ok,
                detail=detail[:500],
                elapsed_ms=elapsed_ms,
            )
        )

    def _load_current_text(self, rel_path: str) -> str:
        if rel_path in self.sandbox.candidate_texts:
            return self.sandbox.candidate_texts[rel_path]
        if hasattr(self.sandbox, "resolve_sandbox_path"):
            sf = self.sandbox.resolve_sandbox_path(rel_path)
            if sf.is_file():
                text = sf.read_bytes().decode("utf-8", errors="strict")
                self.original_texts.setdefault(rel_path, text)
                return text
        rf = self.sandbox.resolve_repo_path(rel_path)
        text = rf.read_bytes().decode("utf-8", errors="strict")
        self.original_texts.setdefault(rel_path, text)
        return text

    def _redact_for_file(self, rel_path: str, text: str) -> str:
        redacted, rmap = redact_secrets(text)
        if rmap:
            merged = self.redaction_maps.setdefault(rel_path, {})
            merged.update(rmap)
        return redacted

    def pre_tool_use(self, tool: str, args: dict[str, Any]) -> str | None:
        if tool not in ALL_TOOLS:
            return f"Unknown tool '{tool}'. Allowed: {', '.join(ALL_TOOLS)}"
        if not isinstance(args, dict):
            return "tool args must be a JSON object."
        if self.phase == "PLAN" and tool not in PLAN_TOOLS:
            return f"Tool '{tool}' is blocked in PLAN phase. Explore first and send decision='enter_act' with a plan."

        stuck_reason = self.stuck.check_before(tool, args)
        if stuck_reason:
            return f"STUCK_GUARD: {stuck_reason}"

        if tool in ("list_files", "grep_search"):
            sub = _normalize_subdir(args.get("subdir", "."))
            if sub is None:
                return "Invalid subdir (must be a safe relative path inside repository)."
            if sub != ".":
                blocked = _is_blocked_file(sub)
                if blocked:
                    return blocked

        elif tool == "read_file":
            rel = normalize_rel_path(str(args.get("path") or ""))
            if not rel:
                return "Invalid file path (must be relative and inside repository)."
            blocked = _is_blocked_file(rel)
            if blocked:
                return blocked

        elif tool == "edit_file":
            rel = normalize_rel_path(str(args.get("path") or ""))
            if not rel:
                return "Invalid file path (must be relative and inside repository)."
            blocked = _is_blocked_file(rel)
            if blocked:
                return blocked
            if rel not in self.allowed_write_files:
                return f"Write denied: '{rel}' is outside allowed_write_files={sorted(self.allowed_write_files)}"
            search = args.get("search")
            replace = args.get("replace")
            if not isinstance(search, str) or not isinstance(replace, str):
                return "edit_file requires string 'search' and 'replace' fields."
            if _added_lines_have_suppression(search, replace):
                return "Policy violation: scanner suppression comments (nosemgrep/nosec/noqa/eslint-disable/@ts-ignore) are forbidden."
            # Prevent deleting redaction placeholders present in search
            for tok in self.redaction_maps.get(rel, {}):
                if tok in search and tok not in replace:
                    return f"Policy violation: redaction placeholder {tok} must be preserved."
            for m in _REDACTION_TOKEN_RE.findall(search):
                if m not in replace:
                    return f"Policy violation: redaction placeholder {m} must be preserved."

        elif tool == "skip_finding":
            fp = str(args.get("fingerprint") or "").strip()
            reason = str(args.get("reason") or "").strip()
            if not fp or not reason:
                return "skip_finding requires non-empty 'fingerprint' and 'reason'."
            if self.target_fingerprints and fp not in self.target_fingerprints:
                return f"Unknown fingerprint '{fp}'. Valid: {sorted(self.target_fingerprints)}"

        elif tool == "verify_sandbox":
            raw_p = args.get("path")
            if raw_p is not None and str(raw_p).strip():
                rel = normalize_rel_path(str(raw_p))
                if not rel:
                    return "Invalid verify_sandbox path."
                if rel not in self.allowed_write_files:
                    return f"verify_sandbox path must be in {sorted(self.allowed_write_files)}"

        for hook in self._pre_hooks:
            err = hook(tool, args, self)
            if err:
                return err
        return None

    def _tool_list_files(self, args: dict[str, Any]) -> ToolOutcome:
        sub = _normalize_subdir(args.get("subdir", ".")) or "."
        pattern = str(args.get("pattern") or "").strip() or None
        try:
            limit = max(1, min(int(args.get("limit", 80)), 150))
        except (TypeError, ValueError):
            limit = 80

        base = self.repo_root if sub == "." else self.sandbox.resolve_repo_path(sub)
        if not base.is_dir():
            return ToolOutcome(False, "list_files", "", error=f"Directory not found: {sub}")

        found: list[str] = []
        for cur_root, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
            for fn in sorted(filenames):
                full = Path(cur_root) / fn
                try:
                    rel = full.relative_to(self.repo_root).as_posix()
                except ValueError:
                    continue
                if _is_blocked_file(rel):
                    continue
                if pattern and not (fnmatch.fnmatch(fn, pattern) or fnmatch.fnmatch(rel, pattern)):
                    continue
                found.append(rel)
                if len(found) >= limit:
                    break
            if len(found) >= limit:
                break

        self.explore_count += 1
        out = "\n".join(found) if found else "(no files matched)"
        return ToolOutcome(True, "list_files", out, data={"count": len(found), "files": found})

    def _tool_read_file(self, args: dict[str, Any]) -> ToolOutcome:
        rel = normalize_rel_path(str(args.get("path") or ""))
        assert rel is not None
        try:
            start = max(1, int(args.get("start_line", 1)))
        except (TypeError, ValueError):
            start = 1
        try:
            end = max(start, int(args.get("end_line", start + 119)))
        except (TypeError, ValueError):
            end = start + 119
        if end - start > 240:
            end = start + 240

        try:
            raw_text = self._load_current_text(rel)
        except FileNotFoundError:
            return ToolOutcome(False, "read_file", "", error=f"File not found: {rel}")
        except UnicodeDecodeError:
            return ToolOutcome(False, "read_file", "", error=f"File is not valid UTF-8: {rel}")

        safe_text = self._redact_for_file(rel, raw_text)
        lines = safe_text.replace("\r\n", "\n").splitlines()
        total = len(lines)
        hi = min(total, end)
        chunk = [f"{i:4d}: {lines[i - 1]}" for i in range(start, hi + 1)] if start <= total else []
        header = f"{rel} (lines {start}-{hi} of {total})"
        out = header + ("\n" + "\n".join(chunk) if chunk else "\n(empty range)")
        self.explore_count += 1
        return ToolOutcome(True, "read_file", out, data={"path": rel, "total_lines": total, "start": start, "end": hi})

    def _tool_grep_search(self, args: dict[str, Any]) -> ToolOutcome:
        query = str(args.get("pattern") or "")
        if not query:
            return ToolOutcome(False, "grep_search", "", error="pattern must be non-empty.")
        if len(query) > 120:
            return ToolOutcome(False, "grep_search", "", error="pattern exceeds 120 chars.")
        sub = _normalize_subdir(args.get("subdir", ".")) or "."
        file_glob = str(args.get("file_glob") or "").strip() or None
        is_regex = bool(args.get("is_regex", False))
        case_sensitive = bool(args.get("case_sensitive", False))
        try:
            max_hits = max(1, min(int(args.get("max_hits", 40)), 80))
        except (TypeError, ValueError):
            max_hits = 40

        base = self.repo_root if sub == "." else self.sandbox.resolve_repo_path(sub)
        if not base.is_dir():
            return ToolOutcome(False, "grep_search", "", error=f"Directory not found: {sub}")

        flags = 0 if case_sensitive else re.IGNORECASE
        if is_regex:
            try:
                rx = re.compile(query, flags)
            except re.error as exc:
                return ToolOutcome(False, "grep_search", "", error=f"Invalid regex: {exc}")
        else:
            rx = re.compile(re.escape(query), flags)

        q_norm = query.strip().replace("\\", "/").lstrip("./").lower()
        target_name = Path(self.primary_file).name.lower()
        if q_norm in {self.primary_file.lower(), target_name}:
            return ToolOutcome(
                False, "grep_search", "",
                error=f"Do not grep_search for the target filename '{query}'. Use target_snippets/read_file, or grep_search for a specific symbol/function/env var.",
            )
        skip_exts = {
            ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".pdf",
            ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp3", ".mp4", ".wav",
            ".ogg", ".zip", ".tar", ".gz", ".7z", ".map", ".pyc", ".pyo",
            ".sqlite", ".db", ".pt", ".pth", ".bin", ".onnx", ".so", ".dll",
            ".exe", ".class", ".jar",
        }
        skip_names = {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "poetry.lock", "Cargo.lock"}
        deadline = time.monotonic() + 4.0
        timed_out = False
        hits: list[str] = []
        for cur_root, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
            for fn in sorted(filenames):
                full = Path(cur_root) / fn
                try:
                    rel = full.relative_to(self.repo_root).as_posix()
                except ValueError:
                    continue
                if _is_blocked_file(rel):
                    continue
                if file_glob and not (fnmatch.fnmatch(fn, file_glob) or fnmatch.fnmatch(rel, file_glob)):
                    continue
                if not file_glob and (fn in skip_names or Path(fn).suffix.lower() in skip_exts):
                    continue
                if time.monotonic() > deadline:
                    timed_out = True
                    break
                try:
                    if full.stat().st_size > 262_144:
                        continue
                    if rel in self.sandbox.candidate_texts:
                        txt = self.sandbox.candidate_texts[rel]
                    else:
                        raw = full.read_bytes()
                        if b"\x00" in raw[:4096]:
                            continue
                        txt = raw.decode("utf-8", errors="ignore")
                except (OSError, UnicodeDecodeError):
                    continue
                for i, ln in enumerate(txt.replace("\r\n", "\n").splitlines(), 1):
                    if rx.search(ln):
                        safe_ln, _ = redact_secrets(ln[:200])
                        hits.append(f"{rel}:{i}: {safe_ln}")
                        if len(hits) >= max_hits:
                            break
                if len(hits) >= max_hits:
                    break
            if timed_out or len(hits) >= max_hits:
                break

        self.explore_count += 1
        out = "\n".join(hits) if hits else "(no matches)"
        if timed_out:
            out += "\n[search truncated at 4s]"
        return ToolOutcome(True, "grep_search", out, data={"hits": len(hits), "timed_out": timed_out})

    def _tool_edit_file(self, args: dict[str, Any]) -> ToolOutcome:
        rel = normalize_rel_path(str(args.get("path") or ""))
        assert rel is not None
        search_in = str(args["search"])
        replace_in = str(args["replace"])
        rmap = self.redaction_maps.get(rel, {})
        search_real = restore_redacted(search_in, rmap) if rmap else search_in
        replace_real = restore_redacted(replace_in, rmap) if rmap else replace_in

        try:
            current_text = self._load_current_text(rel)
        except FileNotFoundError:
            return ToolOutcome(False, "edit_file", "", error=f"File not found: {rel}")
        except UnicodeDecodeError:
            return ToolOutcome(False, "edit_file", "", error=f"File is not valid UTF-8: {rel}")

        patched, mode, err = _apply_unique_search_replace(current_text, search_real, replace_real)
        if patched is None:
            return ToolOutcome(False, "edit_file", "", error=err)

        orig_base = self.original_texts.get(rel, current_text)
        diff_text = make_unified_diff(rel, orig_base, patched)
        self.sandbox.write_candidate(rel, patched)
        if hasattr(self.sandbox, "diffs"):
            self.sandbox.diffs.pop(rel, None)
        self.edited_files.add(rel)
        self.has_unverified_edit = True
        self.last_verify_ok = None
        self.last_diff = diff_text
        msg = f"Applied edit to {rel} (mode={mode}, diff_chars={len(diff_text)}). Run verify_sandbox next."
        return ToolOutcome(
            True,
            "edit_file",
            msg,
            data={"path": rel, "mode": mode, "diff_chars": len(diff_text)},
        )

    def _tool_skip_finding(self, args: dict[str, Any]) -> ToolOutcome:
        fp = str(args.get("fingerprint") or "").strip()
        reason = str(args.get("reason") or "").strip()[:300]
        self.skipped_fingerprints[fp] = reason
        return ToolOutcome(
            True,
            "skip_finding",
            f"Skipped finding {fp}: {reason}",
            data={"fingerprint": fp, "reason": reason},
        )

    def _tool_verify_sandbox(self, args: dict[str, Any]) -> ToolOutcome:
        raw_p = args.get("path")
        rel = normalize_rel_path(str(raw_p)) if raw_p else self.primary_file
        if not rel:
            rel = self.primary_file
        if rel not in self.sandbox.candidate_texts and rel not in self.edited_files:
            return ToolOutcome(False, "verify_sandbox", "", error=f"No edits recorded yet for {rel}.")

        orig_text = self.original_texts.get(rel)
        if orig_text is None:
            orig_text = self.sandbox.resolve_repo_path(rel).read_bytes().decode("utf-8", errors="strict")
            self.original_texts[rel] = orig_text
        patched_text = self.sandbox.candidate_texts[rel]
        diff_text = make_unified_diff(rel, orig_text, patched_text)
        self.last_diff = diff_text

        safety_errors, safety_warnings = self._audit_fn(
            diff_text,
            orig_text,
            patched_text,
            detect_language(rel),
            file_path=rel,
            project_map=self.project_map,
        )
        sf = self.sandbox.resolve_sandbox_path(rel)
        vres = self._verify_fn(
            sf,
            rel_path=rel,
            language=detect_language(rel),
            target_rule_ids={
                str(f.get("rule_id") or "").strip()
                for f in self.target_findings
                if isinstance(f, dict) and str(f.get("rule_id") or "").strip()
                and str(f.get("fingerprint") or "").strip() not in self.skipped_fingerprints
            },
            required_tools=set(self.required_tools) if self.required_tools else None,
            baseline_issues=self.baseline_issues,
            sandbox_root=getattr(self.sandbox, "root", None) or getattr(self.sandbox, "sandbox_root", None),
            run_security=self.run_security_verify,
        )
        sec_failed = self.run_security_verify and (
            vres.security_ok is False or bool(vres.targeted_remaining) or bool(vres.new_regressions)
        )
        passed = (not safety_errors) and (vres.status != "failed") and (vres.syntax_ok is not False) and (not sec_failed)
        diff_res = None
        if passed:
            from .differential import run_differential_check
            diff_fn = getattr(self, "diff_fn", None) or run_differential_check
            diff_res = diff_fn(
                orig_text,
                patched_text,
                detect_language(rel),
                file_path=rel,
            )
            if diff_res.status == "mismatch":
                passed = False
            elif diff_res.status == "error":
                safety_warnings = list(safety_warnings)
                safety_warnings.append(
                    f"Differential check error: {'; '.join(diff_res.notes[:2]) or 'unknown'}"
                )
        critic_res = None
        if passed:
            from .critic import critic_enabled, critic_fail_open, review_patch
            critic_fn = getattr(self, "critic_fn", None)
            if critic_fn is not None or critic_enabled():
                raw_sk = getattr(self, "skipped_fingerprints", None) or {}
                sk_list = (
                    [{"fingerprint": str(k), "reason": str(v)} for k, v in raw_sk.items()]
                    if isinstance(raw_sk, dict)
                    else [{"fingerprint": str(k), "reason": ""} for k in raw_sk]
                )
                critic_res = review_patch(
                    file_path=rel,
                    language=detect_language(rel),
                    diff_text=diff_text,
                    findings=list(self.target_findings or []),
                    provider=str(getattr(self, "critic_provider", "") or ""),
                    project_map=getattr(self, "project_map", None),
                    project_context=getattr(self, "project_context", None),
                    skipped_fingerprints=sk_list,
                    llm_fn=critic_fn,
                )
                if critic_res.rejected:
                    passed = False
                elif critic_res.verdict == "error":
                    if critic_fail_open():
                        safety_warnings = list(safety_warnings)
                        safety_warnings.append(
                            f"Independent critic unavailable ({critic_res.error}); proceeding fail-open."
                        )
                    else:
                        passed = False
        self.last_differential_result = diff_res
        self.last_critic_result = critic_res
        if passed:
            self.sandbox.record_diff(rel, diff_text)
        elif hasattr(self.sandbox, "diffs"):
            self.sandbox.diffs.pop(rel, None)

        self.has_unverified_edit = False
        self.last_verify_ok = passed
        self.last_verify_result = vres
        self.last_safety_errors = list(safety_errors)
        self.last_safety_warnings = list(safety_warnings)

        summary = {
            "passed": passed,
            "status": vres.status,
            "syntax_ok": vres.syntax_ok,
            "syntax_tool": vres.syntax_tool,
            "syntax_output": (vres.syntax_output or "")[:400],
            "security_ok": vres.security_ok,
            "targeted_remaining": list(vres.targeted_remaining),
            "new_regressions": list(vres.new_regressions),
            "safety_errors": safety_errors[:10],
            "safety_warnings": safety_warnings[:10],
        }
        if diff_res is not None:
            summary["differential"] = diff_res.to_dict()
            if diff_res.status == "mismatch":
                summary["differential_feedback"] = diff_res.format_feedback()
        if critic_res is not None:
            summary["critic"] = critic_res.to_dict()
            if critic_res.rejected:
                summary["critic_feedback"] = critic_res.format_feedback()
            elif critic_res.verdict == "error" and not passed:
                summary["critic_feedback"] = f"Independent critic error (fail-closed): {critic_res.error}"
        out = json.dumps(summary, ensure_ascii=True)
        if passed:
            return ToolOutcome(True, "verify_sandbox", out, data=summary)
        return ToolOutcome(False, "verify_sandbox", out, data=summary, error=out)

    def execute_tool(self, tool: str, args: dict[str, Any]) -> ToolOutcome:
        t0 = time.monotonic()
        block_err = self.pre_tool_use(tool, args)
        if block_err:
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            outcome = ToolOutcome(False, tool, "", error=block_err, elapsed_ms=elapsed_ms)
            self._log(
                kind="hook_block",
                tool=tool,
                args_summary=json.dumps(args, ensure_ascii=True, default=str)[:200],
                ok=False,
                detail=block_err,
                elapsed_ms=elapsed_ms,
            )
            return outcome

        dispatch = {
            "list_files": self._tool_list_files,
            "read_file": self._tool_read_file,
            "grep_search": self._tool_grep_search,
            "edit_file": self._tool_edit_file,
            "skip_finding": self._tool_skip_finding,
            "verify_sandbox": self._tool_verify_sandbox,
        }
        outcome = dispatch[tool](args)
        if tool == "edit_file" and outcome.ok:
            self.stuck.reset_tool("verify_sandbox")
        outcome.elapsed_ms = int((time.monotonic() - t0) * 1000)
        args_sum = (
            json.dumps({"path": args.get("path"), "search_len": len(args.get("search", "")), "replace_len": len(args.get("replace", ""))})
            if tool == "edit_file"
            else json.dumps(args, ensure_ascii=True, default=str)[:200]
        )
        self._log(
            kind="tool",
            tool=tool,
            args_summary=args_sum,
            ok=outcome.ok,
            detail=outcome.output if outcome.ok else outcome.error,
            elapsed_ms=outcome.elapsed_ms,
        )
        for hook in self._post_hooks:
            hook(tool, args, outcome, self)
        return outcome

    def try_enter_act(self, plan: str) -> tuple[bool, str]:
        if self.phase == "ACT":
            self._redundant_enter_act += 1
            msg = (
                "Already in ACT phase. Do NOT call enter_act again. "
                "Call edit_file, skip_finding, or verify_sandbox now."
            )
            self._log(kind="hook_block", tool="enter_act", args_summary="already_in_act", ok=False, detail=msg)
            return False, msg
        clean = (plan or "").strip()
        if self.explore_count < 1:
            msg = "PLAN gate: run at least one read_file, grep_search, or list_files before enter_act."
            self._log(kind="hook_block", tool="enter_act", args_summary="PLAN_gate", ok=False, detail=msg)
            return False, msg
        if len(clean) < 10:
            msg = "PLAN gate: provide a concise non-empty 'plan' (>=10 chars) before enter_act."
            self._log(kind="hook_block", tool="enter_act", args_summary="PLAN_gate", ok=False, detail=msg)
            return False, msg
        self.phase = "ACT"
        self.plan_summary = clean[:600]
        self.stuck.interventions = 0
        self._log(kind="transition", tool=None, args_summary="PLAN->ACT", ok=True, detail=self.plan_summary)
        return (
            True,
            "Entered ACT phase. Previous PLAN read/search warnings do not require aborting. "
            "Process every item in PENDING_FINDINGS (edit_file or skip_finding), then call verify_sandbox.",
        )

    def check_exit_gate(self) -> tuple[bool, str, str]:
        all_skipped = bool(self.target_fingerprints) and self.target_fingerprints.issubset(self.skipped_fingerprints)
        if not self.edited_files:
            if all_skipped:
                return True, "skipped", "All target findings were explicitly skipped."
            return False, "blocked", "No edits applied and not all findings were skipped."
        if self.has_unverified_edit:
            return False, "blocked", "Latest edit has not been verified. Call verify_sandbox before finish."
        if self.last_verify_ok is not True:
            return False, "blocked", "Latest verify_sandbox failed. Fix remaining errors/regressions or abort."
        vres = self.last_verify_result
        status = getattr(vres, "status", "full_verified")
        if self.last_safety_warnings and status in {"full_verified", "security_only_verified"}:
            status = "verified_with_warnings"
        elif self.skipped_fingerprints and status == "full_verified":
            status = "partial_verified"
        return True, status, "Deterministic exit gate passed."


_TOOL_ARG_KEYS: dict[str, set[str]] = {
    "list_files": {"subdir", "pattern", "limit"},
    "read_file": {"path", "start_line", "end_line"},
    "grep_search": {"pattern", "subdir", "file_glob", "is_regex", "case_sensitive", "max_hits"},
    "edit_file": {"path", "search", "replace"},
    "skip_finding": {"fingerprint", "reason"},
    "verify_sandbox": {"path"},
}


def run_agent_loop(
    *,
    workspace: AgentWorkspace,
    llm_fn: Callable[[str, str, int], str],
    task_brief: str,
    max_steps: int = 12,
    timeout: int = 120,
    keep_recent_turns: int = 4,
) -> dict[str, Any]:
    condenser = Condenser(keep_recent=keep_recent_turns)
    aborted_reason = ""
    final_status = "needs_manual_review"
    final_summary = ""
    bad_decisions = 0

    for step in range(1, max(1, max_steps) + 1):
        workspace._step = step
        user_prompt = (
            f"TASK:\n{task_brief.strip()}\n\n"
            f"TARGET_FILE={workspace.primary_file} (lang={workspace.language})\n"
            f"ALLOWED_WRITE_FILES={sorted(workspace.allowed_write_files)}\n"
            f"REMAINING_FINGERPRINTS={sorted(workspace.target_fingerprints - set(workspace.skipped_fingerprints))}\n\n"
            + condenser.render(plan_summary=workspace.plan_summary, phase=workspace.phase)
        )
        try:
            raw_reply = llm_fn(AGENT_SYSTEM_PROMPT, user_prompt, timeout)
            action = extract_json_object(raw_reply)
        except Exception as exc:
            err_msg = f"Invalid LLM response at step {step}: {exc}"
            workspace._log(kind="system", tool=None, args_summary="parse_error", ok=False, detail=err_msg)
            condenser.add_turn(step=step, phase=workspace.phase, label="parse_error", ok=False, detail=err_msg)
            should_abort, stuck_msg = workspace.stuck.register_intervention(err_msg[:120])
            if should_abort:
                aborted_reason = stuck_msg
                break
            continue

        decision = str(action.get("decision") or "").strip().lower()
        if decision == "enter_act":
            ok, msg = workspace.try_enter_act(str(action.get("plan") or ""))
            condenser.add_turn(step=step, phase=workspace.phase, label="enter_act", ok=ok, detail=msg)
            if not ok and workspace._redundant_enter_act >= 2:
                should_abort, stuck_msg = workspace.stuck.register_intervention(msg[:180])
                if should_abort:
                    aborted_reason = stuck_msg
                    break
                condenser.add_turn(step=step, phase=workspace.phase, label="stuck_warning", ok=False, detail=stuck_msg)
            continue

        if decision == "abort":
            aborted_reason = str(action.get("summary") or action.get("thought") or "Agent aborted.")[:400]
            workspace._log(kind="abort", tool=None, args_summary="abort", ok=False, detail=aborted_reason)
            break

        if decision == "finish":
            ok, status, msg = workspace.check_exit_gate()
            if ok:
                final_status = status
                final_summary = str(action.get("summary") or msg)[:500]
                workspace._log(kind="finish", tool=None, args_summary="finish", ok=True, detail=final_summary)
                break
            workspace._log(kind="hook_block", tool="finish", args_summary="exit_gate", ok=False, detail=msg)
            condenser.add_turn(step=step, phase=workspace.phase, label="finish_blocked", ok=False, detail=msg)
            should_abort, stuck_msg = workspace.stuck.register_intervention(msg)
            if should_abort:
                aborted_reason = stuck_msg
                break
            condenser.add_turn(step=step, phase=workspace.phase, label="stuck_warning", ok=False, detail=stuck_msg)
            continue

        _dec_low = decision.strip().lower()
        if _dec_low in _TOOL_ARG_KEYS:
            action["tool"] = _dec_low
            decision = "call_tool"
            workspace._log(
                kind="system",
                tool=_dec_low,
                args_summary=f"normalized_decision:{_dec_low}",
                ok=True,
                detail=f"Auto-normalized decision='{_dec_low}' to call_tool/{_dec_low}.",
            )
        if decision == "call_tool":
            _tname = str(action.get("tool") or "").strip()
            _allowed_keys = _TOOL_ARG_KEYS.get(_tname)
            _cur_args = action.get("args")
            if _allowed_keys and (not isinstance(_cur_args, dict) or not _cur_args):
                _flat = {k: action[k] for k in _allowed_keys if k in action}
                if _flat:
                    action["args"] = _flat
                    workspace._log(
                        kind="system",
                        tool=_tname,
                        args_summary=f"normalized_args:{_tname}",
                        ok=True,
                        detail=f"Collected top-level args keys={sorted(_flat.keys())} for {_tname}.",
                    )
        if decision != "call_tool":
            bad_decisions += 1
            tool_hint = decision if decision in {"list_files", "read_file", "grep_search", "edit_file", "skip_finding", "verify_sandbox"} else "<tool_name>"
            msg = (
                f"Invalid decision '{decision}' (keys={sorted(action.keys())[:8]}). "
                "Allowed: call_tool, enter_act, finish, abort. "
                f'To invoke a tool, send {{"decision":"call_tool","tool":"{tool_hint}","args":{{...}}}}.'
            )
            workspace._log(kind="system", tool=None, args_summary=f"bad_decision:{decision[:40]}", ok=False, detail=msg)
            condenser.add_turn(step=step, phase=workspace.phase, label="bad_decision", ok=False, detail=msg)
            if bad_decisions >= 2:
                should_abort, stuck_msg = workspace.stuck.register_intervention(msg[:180])
                if should_abort:
                    aborted_reason = stuck_msg
                    break
                condenser.add_turn(step=step, phase=workspace.phase, label="stuck_warning", ok=False, detail=stuck_msg)
            continue

        tool = str(action.get("tool") or "").strip()
        args = action.get("args") if isinstance(action.get("args"), dict) else {}
        outcome = workspace.execute_tool(tool, args)
        detail = outcome.output if outcome.ok else outcome.error
        condenser.add_turn(step=step, phase=workspace.phase, label=f"tool:{tool}", ok=outcome.ok, detail=detail)

        stuck_reason = workspace.stuck.record_after(tool, args, outcome)
        if stuck_reason:
            should_abort, stuck_msg = workspace.stuck.register_intervention(stuck_reason)
            workspace._log(kind="stuck", tool=tool, args_summary="stuck_detector", ok=False, detail=stuck_msg)
            if should_abort:
                aborted_reason = stuck_msg
                break
            condenser.add_turn(step=step, phase=workspace.phase, label="stuck_warning", ok=False, detail=stuck_msg)

    if final_status == "needs_manual_review" and not aborted_reason:
        aborted_reason = f"Reached max_steps={max_steps} without passing deterministic exit gate."

    vres = workspace.last_verify_result
    return {
        "file_path": workspace.primary_file,
        "language": workspace.language,
        "route": "agent_plan_act",
        "status": final_status,
        "summary": final_summary or aborted_reason,
        "plan": workspace.plan_summary,
        "error": "" if final_status != "needs_manual_review" else aborted_reason,
        "has_diff": bool(workspace.edited_files and workspace.last_diff and final_status != "needs_manual_review"),
        "skipped_fingerprints": dict(workspace.skipped_fingerprints),
        "safety_warnings": list(workspace.last_safety_warnings),
        "syntax_tool": getattr(vres, "syntax_tool", None),
        "security_tool": getattr(vres, "security_tool", None),
        "findings_before": getattr(vres, "findings_before", None),
        "findings_after": getattr(vres, "findings_after", None),
        "attempts": workspace._step,
        "event_log": [e.to_dict() for e in workspace.event_log],
        "last_attempt_diff": workspace.last_diff[:4000],
    }
