from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .patch_schema import make_unified_diff

EXCLUDED_RULES = {
    "B104": "Excluded intentionally: replacing 0.0.0.0 can break Docker networking unless HOST is configured.",
}

_NPMRC_RULE_KEY = "npm-missing-minimum-release-age"
_NGINX_H2C_RULE_KEY = "possible-nginx-h2c-smuggling"

_NPMRC_MIN_AGE_RE = re.compile(r"^([ \t]*min-release-age[ \t]*=[ \t]*)(.*?)([ \t]*)$")
_NGINX_LOC_RE = re.compile(r"^\s*location\b\s+(?:(?:=|~\*|~|\^~)\s+)?([^\s{]+)", re.IGNORECASE)
_NGINX_HTTP11_RE = re.compile(r"^\s*proxy_http_version\s+1\.1\s*;", re.IGNORECASE)
_NGINX_UPGRADE_RE = re.compile(r"^\s*proxy_set_header\s+Upgrade\b[^;]*;", re.IGNORECASE)
_NGINX_CONN_RE = re.compile(r"^([ \t]*)proxy_set_header\s+Connection\b[^;]*;([ \t]*)$", re.IGNORECASE)
_NGINX_GUARD_RE = re.compile(r"""if\s*\(\s*\$http_upgrade\s*!=\s*['"]['"]\s*\)""", re.IGNORECASE)
_WS_LOC_RE = re.compile(
    r"(?:^|[/=~\s])(?:ws|wss|websocket|websockets|socket\.io|sockjs|hmr|webpack-hmr|_next/webpack-hmr|signalr|cable)(?:$|[/\s?$])",
    re.IGNORECASE,
)


@dataclass
class DeterministicFixResult:
    changed: bool
    new_text: str
    applied_rules: list[str] = field(default_factory=list)
    applied_fingerprints: list[str] = field(default_factory=list)
    skipped_reasons: list[str] = field(default_factory=list)
    summaries: list[str] = field(default_factory=list)
    handled: bool = False
    diff_text: str = ""
    fixer_ids: list[str] = field(default_factory=list)

    @property
    def patched_text(self) -> str:
        return self.new_text

    @property
    def target_rule_ids(self) -> list[str]:
        return self.applied_rules

    @property
    def summary(self) -> str:
        return "; ".join(self.summaries) or "Applied deterministic security fix."


def _detect_eol(text: str) -> str:
    return "\r\n" if "\r\n" in text else "\n"


def _strip_line_eol(raw_line: str) -> tuple[str, str]:
    if raw_line.endswith("\r\n"):
        return raw_line[:-2], "\r\n"
    if raw_line.endswith("\n"):
        return raw_line[:-1], "\n"
    if raw_line.endswith("\r"):
        return raw_line[:-1], "\r"
    return raw_line, ""


def _strip_nginx_comment(line: str) -> str:
    in_quote: str | None = None
    escaped = False
    out: list[str] = []
    for ch in line:
        if escaped:
            out.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_quote is not None:
            out.append(ch)
            escaped = True
            continue
        if in_quote is not None:
            out.append(ch)
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"'):
            in_quote = ch
            out.append(ch)
            continue
        if ch == "#":
            break
        out.append(ch)
    return "".join(out)


def _brace_delta(line: str) -> int:
    code = _strip_nginx_comment(line)
    in_quote: str | None = None
    escaped = False
    delta = 0
    for ch in code:
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quote is not None:
            escaped = True
            continue
        if in_quote is not None:
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"'):
            in_quote = ch
            continue
        if ch == "{":
            delta += 1
        elif ch == "}":
            delta -= 1
    return delta


def fix_npmrc_min_release_age(text: str, *, min_days: int = 7) -> tuple[str, bool, str]:
    eol = _detect_eol(text)
    if not text:
        return f"min-release-age = {min_days}{eol}", True, "added_min_release_age"

    lines = text.splitlines(keepends=True)
    new_lines: list[str] = []
    found_any = False
    changed = False

    for raw in lines:
        body, line_eol = _strip_line_eol(raw)
        stripped = body.lstrip(" \t")
        if stripped.startswith(("#", ";")):
            new_lines.append(raw)
            continue
        m = _NPMRC_MIN_AGE_RE.match(body)
        if not m:
            new_lines.append(raw)
            continue
        found_any = True
        val = m.group(2).strip()
        if re.fullmatch(r"\d+", val) and int(val) >= min_days:
            new_lines.append(raw)
            continue
        new_lines.append(f"{m.group(1)}{min_days}{m.group(3)}{line_eol}")
        changed = True

    if found_any:
        if not changed:
            return text, False, "already_compliant"
        return "".join(new_lines), True, "updated_min_release_age"

    last_body, last_eol = _strip_line_eol(lines[-1])
    if last_eol == "":
        lines[-1] = last_body + eol
        lines.append(f"min-release-age = {min_days}")
    else:
        lines.append(f"min-release-age = {min_days}{eol}")
    return "".join(lines), True, "added_min_release_age"


def _find_nginx_locations(lines: list[str]) -> list[tuple[int, int, str]]:
    blocks: list[tuple[int, int, str]] = []
    depth = 0
    i = 0
    n = len(lines)
    while i < n:
        body, _ = _strip_line_eol(lines[i])
        code = _strip_nginx_comment(body)
        m = _NGINX_LOC_RE.match(code)
        if m:
            loc_path = m.group(1).strip()
            start_depth = depth
            delta = _brace_delta(body)
            depth += delta
            if delta > 0 or "{" in code:
                j = i
                if depth <= start_depth:
                    blocks.append((i, j, loc_path))
                else:
                    while j + 1 < n:
                        j += 1
                        jb, _ = _strip_line_eol(lines[j])
                        depth += _brace_delta(jb)
                        if depth <= start_depth:
                            blocks.append((i, j, loc_path))
                            break
                i = j + 1
                continue
        else:
            depth += _brace_delta(body)
        i += 1
    return blocks


def fix_nginx_h2c_smuggling(
    text: str,
    *,
    app_context: dict[str, Any] | None = None,
    target_lines: set[int] | None = None,
) -> tuple[str, bool, str]:
    if not isinstance(app_context, dict) or "uses_websockets" not in app_context:
        return text, False, "uses_websockets_unknown"
    if app_context.get("uses_websockets") is not False:
        return text, False, "uses_websockets_enabled"

    eol = _detect_eol(text)
    lines = text.splitlines(keepends=True)
    locations = _find_nginx_locations(lines)
    if not locations:
        return text, False, "no_location_block"

    edits: dict[int, list[str]] = {}
    removed: set[int] = set()
    touched = 0

    for start_i, end_i, loc_path in locations:
        if target_lines:
            if not any((start_i + 1) <= ln <= (end_i + 1) for ln in target_lines):
                continue
        if _WS_LOC_RE.search(loc_path):
            if target_lines:
                return text, False, f"websocket_location:{loc_path}"
            continue

        http11_idx: int | None = None
        upgrade_idxs: list[int] = []
        conn_idxs: list[int] = []
        has_guard = False
        unsafe_multiline = False

        for idx in range(start_i, end_i + 1):
            body, _ = _strip_line_eol(lines[idx])
            code = _strip_nginx_comment(body)
            if _NGINX_GUARD_RE.search(code):
                has_guard = True
            if _NGINX_HTTP11_RE.match(code):
                if code.count(";") > 1:
                    unsafe_multiline = True
                if http11_idx is None:
                    http11_idx = idx
            if _NGINX_UPGRADE_RE.match(code):
                if code.count(";") > 1:
                    unsafe_multiline = True
                upgrade_idxs.append(idx)
            if _NGINX_CONN_RE.match(code):
                if code.count(";") > 1:
                    unsafe_multiline = True
                conn_idxs.append(idx)

        if http11_idx is None or not upgrade_idxs:
            continue
        if unsafe_multiline:
            return text, False, "non_standard_multiline_directive"

        touched += 1
        ref_body, ref_eol = _strip_line_eol(lines[http11_idx])
        use_eol = ref_eol or eol
        indent = ref_body[: len(ref_body) - len(ref_body.lstrip(" \t"))]

        for u_idx in upgrade_idxs:
            removed.add(u_idx)

        for c_idx in conn_idxs:
            cb, ce = _strip_line_eol(lines[c_idx])
            cm = _NGINX_CONN_RE.match(cb)
            if cm:
                edits[c_idx] = [f'{cm.group(1)}proxy_set_header Connection "";{cm.group(2)}{ce or use_eol}']

        extra_after_http11: list[str] = [ref_body + use_eol]
        if not conn_idxs:
            extra_after_http11.append(f'{indent}proxy_set_header Connection "";{use_eol}')
        if not has_guard:
            extra_after_http11.append(f'{indent}if ($http_upgrade != "") {{ return 400; }}{use_eol}')
        if len(extra_after_http11) > 1:
            edits[http11_idx] = extra_after_http11

    if touched == 0:
        return text, False, "no_matching_h2c_block"

    out: list[str] = []
    for idx, raw in enumerate(lines):
        if idx in removed:
            continue
        if idx in edits:
            out.extend(edits[idx])
        else:
            out.append(raw)
    new_text = "".join(out)
    if new_text == text:
        return text, False, "already_compliant"
    return new_text, True, "hardened_nginx_h2c"


def _finding_line(f: dict[str, Any]) -> int | None:
    for key in ("start_line", "line"):
        v = f.get(key)
        if isinstance(v, int) and v > 0:
            return v
    loc = str(f.get("location") or "")
    m = re.search(r":(\d+)(?::\d+)?$", loc)
    return int(m.group(1)) if m else None


def can_handle_rule(rule_id: str) -> bool:
    rid = str(rule_id or "").strip().lower()
    if rid.upper() in EXCLUDED_RULES:
        return False
    return (_NPMRC_RULE_KEY in rid) or (_NGINX_H2C_RULE_KEY in rid)


def apply_deterministic_fixes(
    file_path: str,
    text: str,
    findings: list[dict[str, Any]],
    app_context: dict[str, Any] | None = None,
) -> DeterministicFixResult:
    norm_path = file_path.replace("\\", "/")
    basename = Path(norm_path).name.lower()
    cur_text = text
    applied_rules: list[str] = []
    applied_fps: list[str] = []
    skipped_reasons: list[str] = []
    summaries: list[str] = []

    npmrc_findings = [
        f for f in findings
        if _NPMRC_RULE_KEY in str(f.get("rule_id") or "").lower()
    ]
    if npmrc_findings:
        if basename == ".npmrc":
            updated, changed, reason = fix_npmrc_min_release_age(cur_text, min_days=7)
            if changed:
                cur_text = updated
                summaries.append(f".npmrc: {reason} (min-release-age = 7)")
                for f in npmrc_findings:
                    rid = str(f.get("rule_id") or "")
                    fp = str(f.get("fingerprint") or "")
                    if rid and rid not in applied_rules:
                        applied_rules.append(rid)
                    if fp and fp not in applied_fps:
                        applied_fps.append(fp)
            else:
                skipped_reasons.append(f"npmrc:{reason}")
        else:
            skipped_reasons.append(f"npmrc:unexpected_filename:{basename}")

    h2c_findings = [
        f for f in findings
        if _NGINX_H2C_RULE_KEY in str(f.get("rule_id") or "").lower()
    ]
    if h2c_findings:
        tlines = {ln for f in h2c_findings if (ln := _finding_line(f)) is not None}
        updated, changed, reason = fix_nginx_h2c_smuggling(
            cur_text,
            app_context=app_context,
            target_lines=tlines or None,
        )
        if changed:
            cur_text = updated
            summaries.append(f"{norm_path}: {reason} (removed Upgrade, Connection=\"\", guard 400)")
            for f in h2c_findings:
                rid = str(f.get("rule_id") or "")
                fp = str(f.get("fingerprint") or "")
                if rid and rid not in applied_rules:
                    applied_rules.append(rid)
                if fp and fp not in applied_fps:
                    applied_fps.append(fp)
        else:
            skipped_reasons.append(f"nginx_h2c:{reason}")

    changed = cur_text != text
    fixer_ids: list[str] = []
    if any(_NPMRC_RULE_KEY in r.lower() for r in applied_rules):
        fixer_ids.append("npmrc_min_release_age")
    if any(_NGINX_H2C_RULE_KEY in r.lower() for r in applied_rules):
        fixer_ids.append("nginx_h2c_smuggling")
    diff_text = make_unified_diff(norm_path, text, cur_text) if changed else ""
    return DeterministicFixResult(
        changed=changed,
        new_text=cur_text,
        applied_rules=applied_rules,
        applied_fingerprints=applied_fps,
        skipped_reasons=skipped_reasons,
        summaries=summaries,
        handled=(changed and bool(applied_rules)),
        diff_text=diff_text,
        fixer_ids=fixer_ids,
    )

def is_fully_deterministic(
    file_path: str,
    findings: list[dict[str, Any]],
    app_context: dict[str, Any] | None = None,
) -> bool:
    """Return True only when every finding on file_path can be safely handled deterministically."""
    if not findings:
        return False
    norm_path = str(file_path or "").replace("\\", "/")
    basename = Path(norm_path).name.lower()
    uses_ws = (app_context or {}).get("uses_websockets")
    for f in findings:
        rid = str(f.get("rule_id") or "").lower()
        if not can_handle_rule(rid):
            return False
        if _NPMRC_RULE_KEY in rid and basename != ".npmrc":
            return False
        if _NGINX_H2C_RULE_KEY in rid and uses_ws is not False:
            return False
    return True
