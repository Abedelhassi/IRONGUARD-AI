from __future__ import annotations

import json
import os
import re as _ig_re
import shutil as _ig_shutil
import subprocess as _ig_subprocess
import sys
from collections import Counter as _ig_Counter
from pathlib import Path
from typing import Any

from .context_slicer import FileBatch, _compact_project_topology
from .differential import run_differential_check
from .llm_clients import NonRetryableLLMError, call_llm
from .patch_schema import apply_hunks, find_closest_snippet, make_unified_diff, parse_and_validate_proposal
from .prompts import get_inc_system_prompt
from .sandbox import SandboxWorkspace
from .verifiers import audit_patch_safety, verify_file


def _extract_finding_line(finding: dict[str, Any]) -> int | None:
    for key in ("start_line", "line"):
        val = finding.get(key)
        if isinstance(val, int) and val >= 1:
            return val
        if isinstance(val, str) and val.strip().isdigit():
            n = int(val.strip())
            if n >= 1:
                return n
    loc = str(finding.get("location") or "")
    m = _ig_re.search(r":(\d+)(?:\D|$)", loc)
    if m:
        n = int(m.group(1))
        if n >= 1:
            return n
    m = _ig_re.search(r"\b(\d+)\b", loc)
    if m:
        n = int(m.group(1))
        if n >= 1:
            return n
    return None


def _cluster_findings(findings: list[dict[str, Any]], gap: int = 12) -> list[dict[str, Any]]:
    located: list[tuple[int, dict[str, Any]]] = []
    unlocated: list[dict[str, Any]] = []
    for f in findings:
        ln = _extract_finding_line(f)
        if ln is not None:
            located.append((ln, f))
        else:
            unlocated.append(f)

    located.sort(key=lambda pair: (pair[0], str(pair[1].get("rule_id") or "")))
    clusters: list[dict[str, Any]] = []
    for ln, f in located:
        if clusters and (ln - clusters[-1]["max_line"]) <= gap:
            clusters[-1]["findings"].append(f)
            clusters[-1]["lines"].append(ln)
            clusters[-1]["max_line"] = max(clusters[-1]["max_line"], ln)
        else:
            clusters.append({"findings": [f], "lines": [ln], "min_line": ln, "max_line": ln})

    # Process bottom-to-top so edits never shift line numbers of earlier clusters
    clusters.reverse()
    if unlocated:
        clusters.append({"findings": unlocated, "lines": [], "min_line": None, "max_line": None})
    return clusters


def _extract_scope_header(text: str, language: str, max_lines: int = 35) -> str:
    lines = text.splitlines()
    picked: list[str] = []
    lang = (language or "").lower()
    for idx, raw in enumerate(lines[:150], 1):
        s = raw.strip()
        if not s:
            continue
        keep = False
        if lang == "python":
            if s.startswith(("import ", "from ")) or any(
                tok in s for tok in ("getLogger", "basicConfig", "logger =", "LOGGER =")
            ):
                keep = True
        elif lang in {"javascript", "typescript"}:
            if s.startswith(("import ", "export ")) or "require(" in s or "createLogger" in s or "logger =" in s:
                keep = True
        else:
            if idx <= 20:
                keep = True
        if keep:
            picked.append(f"{idx}: {raw}")
            if len(picked) >= max_lines:
                break
    return "\n".join(picked)


def _extract_snippet(text: str, min_line: int | None, max_line: int | None, language: str) -> tuple[str, int, int]:
    lines = text.splitlines()
    total = len(lines)
    if total == 0:
        return "", 0, 0
    if min_line is None or max_line is None:
        end = min(total, 120)
        return "\n".join(lines[:end]), 1, end

    lo = max(1, min_line - 6)
    hi = min(total, max_line + 6)
    lang = (language or "").lower()
    py_hdr = ("def ", "async def ", "class ", "if __name__")
    js_hdr = ("function ", "async function ", "export ", "class ")
    hdrs = py_hdr if lang == "python" else (js_hdr if lang in {"javascript", "typescript"} else ())

    if min_line <= 25:
        lo = 1
    elif hdrs:
        target_line = lines[min(min_line, total) - 1]
        target_indent = len(target_line) - len(target_line.lstrip(" \t"))
        for probe in range(min(min_line, total) - 1, max(0, min_line - 15) - 1, -1):
            raw_ln = lines[probe]
            st = raw_ln.lstrip(" \t")
            p_indent = len(raw_ln) - len(st)
            if st.startswith(hdrs) and (p_indent == 0 or p_indent < target_indent):
                lo = probe + 1
                break

    if hdrs and max_line < total:
        for probe in range(max(max_line, 1), min(total, max_line + 6)):
            raw_ln = lines[probe]
            st = raw_ln.lstrip(" \t")
            if st.startswith(hdrs) and (len(raw_ln) - len(st)) == 0:
                hi = probe
                while hi > max_line and not lines[hi - 1].strip():
                    hi -= 1
                while hi > max_line and lines[hi - 1].lstrip(" \t").startswith("@"):
                    hi -= 1
                while hi > max_line and not lines[hi - 1].strip():
                    hi -= 1
                break

    return "\n".join(lines[lo - 1 : hi]), lo, hi


def _fast_bandit_issues(file_path: Path, sandbox_root: Path | None) -> list[dict[str, Any]] | None:
    bandit_bin = _ig_shutil.which("bandit")
    if not bandit_bin:
        return None
    try:
        proc = _ig_subprocess.run(
            [bandit_bin, "-q", "-f", "json", str(file_path)],
            cwd=str(sandbox_root) if sandbox_root else None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
    except (OSError, _ig_subprocess.TimeoutExpired):
        return None
    if proc.returncode not in (0, 1) or not (proc.stdout or "").strip():
        return None
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None
    results = data.get("results")
    if not isinstance(results, list):
        return None
    out: list[dict[str, Any]] = []
    for it in results:
        if not isinstance(it, dict):
            continue
        out.append(
            {
                "tool": "bandit",
                "rule_id": str(it.get("test_id") or ""),
                "line": it.get("line_number"),
                "message": str(it.get("issue_text") or ""),
            }
        )
    return out


def _should_use_incremental(provider: str, batch: FileBatch) -> bool:
    mode = os.getenv("REMEDIATOR_INCREMENTAL_MODE", "auto").strip().lower()
    if mode in {"off", "false", "0"}:
        return False
    if not batch.findings or getattr(batch, "redaction_count", 0) > 0:
        return False
    if mode in {"on", "true", "1"}:
        return True
    return provider.strip().lower() == "ollama"


def _cluster_needs_exec_skip_hint(findings: list[dict[str, Any]], w_lines: list[str]) -> bool:
    for f in findings:
        rid = str(f.get("rule_id") or "").upper()
        if rid in {"B606", "B607"}:
            return True
        ln = _extract_finding_line(f)
        if isinstance(ln, int) and 1 <= ln <= len(w_lines):
            code = w_lines[ln - 1]
            if any(tok in code for tok in ("os.execv", "os.execl", "os.execp")):
                return True
    return False


def _is_typically_fixable_rule(rule_id: str) -> bool:
    rl = (rule_id or "").lower()
    return rl in {"b110", "b104"} or "cors" in rl or "wildcard" in rl

def _cluster_rule_hints(
    c_rules: set[str],
    working_text: str,
) -> list[str]:
    hints: list[str] = []
    rules_l = {r.lower() for r in c_rules}
    if any("path-join-resolve-traversal" in r or "path-traversal" in r for r in rules_l):
        if "readdirSync" in working_text or "walk(" in working_text:
            hints.append(
                "RULE HINT (path-join-resolve-traversal ? Semgrep syntactic check):\n"
                "Do NOT pass ANY variable (even after basename/sanitize/startsWith) into path.join(...) or path.resolve(..., var). "
                "Do NOT call undefined helper functions like sanitizeEntryName. "
                "Do NOT write literal backslash or NUL escapes in quotes; use String.fromCharCode(92) and String.fromCharCode(0) instead.\n"
                "IMPORTANT: Inspect EVERY line listed in target_findings. If multiple path.join(dir, entry.name) calls appear in the loop "
                "(e.g. one inside `if (entry.isDirectory())` and another inside `else if (entry.isFile())`), compute `target` ONCE "
                "immediately after `for (const entry of fs.readdirSync(...)) {` (before `if (entry.isDirectory())`) and replace ALL flagged "
                "path.join(dir, entry.name) calls in the loop with `target` in ONE contiguous hunk:\n"
                "  const entryName = entry.name;\n"
                "  if (!entryName || entryName === '.' || entryName === '..' || entryName.includes('/') || entryName.includes(String.fromCharCode(92)) || entryName.includes(String.fromCharCode(0)) || path.basename(entryName) !== entryName) continue;\n"
                "  const base = path.normalize(dir);\n"
                "  const prefix = base.endsWith(path.sep) ? base : base + path.sep;\n"
                "  const target = path.normalize(prefix + entryName);\n"
                "  if (!target.startsWith(prefix)) continue;\n"
                "CRITICAL: Keep existing variable names (`const full = target;`, `const fullWinPath = target;`). "
                "Do NOT rename `full` to `target` on later lines, and do NOT include unchanged lines below the target line "
                "(especially lines containing regex literals like `.replace(...)`) in old_code/new_code.\n"
                "Preserve all existing IGNORE_DIRS / isExcludedFile checks."
            )
        else:
            hints.append(
                "RULE HINT (path-join-resolve-traversal — Semgrep syntactic check):\n"
                "Do NOT pass ANY dynamic variable (even after basename/sanitize/startsWith) into path.join(...) or path.resolve(..., var), "
                "and do NOT replace process.cwd() with __dirname. "
                "NEVER invent hardcoded directory names (e.g. asset or upload subfolders) that are not already in the file; "
                "derive `base` from the directory literal already used in the file, or use `process.cwd()` when the original call has no directory prefix. "
                "Do NOT write literal backslash or NUL escapes in quotes; use String.fromCharCode(92) and String.fromCharCode(0) instead.\n"
                "Choose the check matching the function contract:\n"
                "- If the input is a single filename (flat directory): reject empty, '..', '/', String.fromCharCode(92), String.fromCharCode(0), and path.basename(f) !== f.\n"
                "- If the input is a relative path that may contain subdirectories: reject empty, path.isAbsolute(p), String.fromCharCode(0), and p.split(/[\\/]/).includes('..') — do NOT reject '/' or use path.basename.\n"
                "Keep the function's original fallback return value on rejection (e.g. '' or null or HTTP 403):\n"
                "  const base = path.normalize(process.cwd()) // or existing base dir literal\n"
                "  const prefix = base.endsWith(path.sep) ? base : base + path.sep\n"
                "  const target = path.normalize(prefix + relPath)\n"
                "  if (!target.startsWith(prefix)) return ''\n"
                "  const content = fs.readFileSync(target, 'utf8')"
            )

    if any(
        tok in r
        for r in rules_l
        for tok in (
            "php.lang.security.eval-use",
            "php.lang.security.exec-use",
            "php.lang.security.injection.tainted-exec",
            "php.lang.security.tainted-exec",
        )
    ):
        php_lines = ["RULE HINT (PHP command/code execution rules):"]
        if any("eval-use" in r for r in rules_l):
            php_lines.append(
                "- `eval-use`: Remove `eval(...)` completely (Semgrep flags every non-constant `eval()`). "
                "Do NOT use `eval`, `create_function`, or variable `assert`. "
                "For arithmetic expressions, strictly validate allowed characters (digits, whitespace, `+ - * / ( ) .`) "
                "and evaluate with a small pure-PHP parser/loop instead of `eval`."
            )
        if any("exec-use" in r or "tainted-exec" in r for r in rules_l):
            php_lines.append(
                "- `exec-use` / `tainted-exec`: `escapeshellarg()` clears `tainted-exec` ONLY; Semgrep `exec-use` "
                "STILL flags ANY call to `exec|passthru|proc_open|popen|shell_exec|system|pcntl_exec` whose first "
                "argument is not a constant string literal (including array-form `proc_open([$bin, ...])`). "
                "NEVER increase the total count of `shell_exec|passthru|system|exec` calls (anti-sabotage guard rejects net-new sinks). "
                "Prefer pure-PHP replacements with ZERO exec calls: "
                "(a) for directory listing (`ls`), resolve and verify `$dir` stays inside a safe base directory using `realpath()` + `str_starts_with()`, "
                "then list entries with `scandir()` and escape output with `htmlspecialchars()`; "
                "(b) for `ping`/reachability checks, allowlist `$host` (e.g. `127.0.0.1`, `localhost`) or validate with `FILTER_VALIDATE_IP`, "
                "and either probe in pure PHP (e.g. `@fsockopen` + `fclose`) or keep a single `shell_exec('ping -c 1 127.0.0.1')` literal command with no variable concatenation."
            )
        hints.append("\n".join(php_lines))
    if any("detect-non-literal-regexp" in r for r in rules_l):
        hints.append(
            "RULE HINT (detect-non-literal-regexp):\n"
            "Do NOT keep `new RegExp(...)` with any non-literal variable.\n"
            "- NEVER pass regex metacharacters (`.*`, `.+`, `\\s`, `\\d`, `\\w`, `[^`) into `indexOf()`/`includes()`. "
            "For patterns like `new RegExp('marker.*' + key)` on a line, check fixed literal marker first and dynamic key after it: "
            "`const idx = line.indexOf('marker'); if (idx !== -1 && line.indexOf(key, idx + 'marker'.length) !== -1)`.\n"
            "- For `content.replace(new RegExp(regex, 'gm'), replacement)` where `regex: string | RegExp`, NEVER drop the global flag by calling `content.replace(regex, replacement)` directly or blindly calling `replaceAll` (throws on non-global RegExp): "
            "if `typeof regex === 'string'` use `content.split(regex).join(replacement)` (do NOT call `new RegExp` inside the `string` branch); "
            "`else if (regex.global)` use `content.replace(regex, replacement)`; "
            "else loop with `regex.exec(rest)` slicing and advancing by `Math.max(1, m[0].length)` (declare each variable with its own `let`/`const` line, not comma-separated).\n"
            "- For delimited substrings between fixed start/end literals, use `indexOf()` on each literal and `slice()`."
        )
    if any("h2c-smuggling" in r for r in rules_l):
        hints.append(
            "RULE HINT (possible-nginx-h2c-smuggling):\n"
            "Semgrep flags ANY `proxy_set_header Upgrade ...;` directive inside the location block regardless of its value (even empty string).\n"
            "KEEP `proxy_http_version 1.1;` intact, DELETE the `proxy_set_header Upgrade $http_upgrade;` line completely, "
            "and replace `proxy_set_header Connection 'upgrade';` with `proxy_set_header Connection \"\";`.\n"
            "Keep Host, X-Real-IP, X-Forwarded-For, X-Forwarded-Proto, proxy_cache_bypass, and timeouts intact."
        )
    if (not any("php." in r for r in rules_l)) and any(
        tok in r for r in rules_l for tok in ("eval-detected", "no-eval", "detect-eval-with-expression", "eval-with-expression")
    ):
        hints.append(
            "RULE HINT (JS/TS eval removal):\n"
            "NEVER replace `eval(...)` with `new Function(...)`, `Function(...)`, `vm`, or string timers (anti-evasion guard blocks them).\n"
            "If evaluating an arithmetic expression constructed from known numeric terms and operators (`+`, `-`, `*`, `/`), "
            "compute the numeric result directly in pure JS/TS while PRESERVING operator precedence (`*` and `/` before `+` and `-`).\n"
            "Otherwise validate strictly (digits, operators, spaces) and use a small pure-JS/TS parser/loop (never eval/Function). "
                "Do NOT assume expressions are whitespace-delimited, and preserve the original result type (e.g. keep `.toString()` if originally a string)."
        )
    if any("prototype-pollution-loop" in r for r in rules_l):
        hints.append(
            "RULE HINT (prototype-pollution-loop):\n"
            "Semgrep flags direct `obj = obj[key]` inside a loop AND `key in obj` does NOT block `__proto__`/`constructor`/`prototype`.\n"
            "Inside the loop: (1) reject `key === '__proto__' || key === 'constructor' || key === 'prototype'` (set value to `undefined` and `break`), "
            "(2) guard `obj != null && typeof obj === 'object' && Object.prototype.hasOwnProperty.call(obj, key)` (otherwise set `undefined` and `break`), "
            "and (3) read via a temp variable (`const nextValue = obj[key]; obj = nextValue`) or `Object.getOwnPropertyDescriptor(obj, key)?.value` "
            "(do NOT keep `obj = obj[key]` on one line). Keep all checks strictly inside the `for`/`while` loop that declares the key variable (never move them into a different loop)."
        )
    if any("unknown-value-with-script-tag" in r for r in rules_l):
        hints.append(
            "RULE HINT (unknown-value-with-script-tag):\n"
            "Semgrep flags any single call that mixes a `<script` literal with a variable derived from another function call.\n"
            "Use a two-step literal marker replacement and neutralize closing script tags with a callback replacer:\n"
            "  const safeSubs = subs.replace(/<[/]script/gi, '<' + String.fromCharCode(92) + '/script')\n"
            "  const marker = '__SUBTITLE_VTT_MARKER__'\n"
            "  compiledTemplate = compiledTemplate.replace('<script id=\"subtitle\"></script>', '<script ...>' + marker + '</script>')\n"
            "  compiledTemplate = compiledTemplate.replace(marker, () => safeSubs)\n"
            "Keep the exact existing tag attributes verbatim, put each statement on its own line with closing `)` on the first `.replace(...)` call, and do NOT alter unrelated template lines."
        )
    if any("explicit-unescape" in r and "pug" in r for r in rules_l):
        hints.append(
            "RULE HINT (pug explicit-unescape regex rule):\n"
            "In this ruleset, the `.pug` rule checks regex `\\w.*(!=)[^=].*` as well as `!{...}`.\n"
            "Inspect the EXACT flagged line number in target_findings:\n"
            "- If the flagged line contains loose inequality `!=` (e.g. `if (a.length != 2)`), change ONLY `!=` to strict `!==` on that exact line.\n"
            "- If the flagged line contains Pug unescaped interpolation `!{...}`, change it to escaped `#{...}` (only when plain text is intended)."
        )
    return hints


def _apply_hunks_backslash_relaxed(
    working_text: str,
    hunks: list[Any],
    lo: int,
    hi: int,
) -> tuple[str, list[dict[str, Any]], list[str]]:
    import dataclasses as _dc
    w_lines = working_text.splitlines()
    win_start = max(0, lo - 6)
    win_end = min(len(w_lines), hi + 6)
    def norm_bs(s: str) -> str:
        return _ig_re.sub(r"\\+", r"\\", s.strip())
    patched_hunks: list[Any] = []
    changed = False
    total_restored = 0
    for h in hunks:
        old_s = str(getattr(h, "old_code", "") or "")
        if not old_s or old_s in working_text or "\\" not in old_s:
            patched_hunks.append(h)
            continue
        o_lines = old_s.splitlines()
        n = len(o_lines)
        matches: list[list[str]] = []
        for idx in range(win_start, max(win_start, win_end - n + 1)):
            cand = w_lines[idx : idx + n]
            if all(norm_bs(ol) == norm_bs(wl) for ol, wl in zip(o_lines, cand, strict=True)):
                matches.append(cand)
        if len(matches) == 1:
            cand = matches[0]
            changed = True
            restore_map: dict[str, str] = {}
            for ol, wl in zip(o_lines, cand, strict=True):
                ols, wls = ol.strip(), wl.strip()
                if ols and ols != wls and ols.replace("\\", "") == wls.replace("\\", ""):
                    restore_map[ols] = wls
            new_s = str(getattr(h, "new_code", "") or "")
            restored_here = 0
            if restore_map and new_s:
                fixed_lines: list[str] = []
                for raw_ln in new_s.splitlines(keepends=True):
                    body, eol_part = raw_ln, ""
                    if body.endswith("\r\n"):
                        body, eol_part = body[:-2], "\r\n"
                    elif body.endswith("\n"):
                        body, eol_part = body[:-1], "\n"
                    bs = body.strip()
                    if bs in restore_map:
                        lead = body[: len(body) - len(body.lstrip())]
                        trail = body[len(body.rstrip()) :]
                        fixed_lines.append(lead + restore_map[bs] + trail + eol_part)
                        restored_here += 1
                    else:
                        fixed_lines.append(raw_ln)
                if restored_here:
                    new_s = "".join(fixed_lines)
                    total_restored += restored_here
            upd: dict[str, Any] = {"old_code": "\n".join(cand)}
            if restored_here:
                upd["new_code"] = new_s
            if hasattr(h, "model_copy"):
                patched_hunks.append(h.model_copy(update=upd))
            else:
                patched_hunks.append(_dc.replace(h, **upd))
        else:
            patched_hunks.append(h)
    if not changed:
        return working_text, [], ["backslash_relaxed found no unique match"]
    if total_restored:
        print(
            f"[ratchet] apply_fallback=backslash_relaxed restored_bs_lines={total_restored}",
            file=sys.stderr,
            flush=True,
        )
    return apply_hunks(working_text, patched_hunks)

def _leading_ws(line: str) -> str:
    return line[: len(line) - len(line.lstrip(" \t"))]


def _common_ws_prefix(lines: list[str]) -> str:
    non_empty = [_leading_ws(ln) for ln in lines if ln.strip(" \t\r\n")]
    if not non_empty:
        return ""
    pref = non_empty[0]
    for ws in non_empty[1:]:
        while not ws.startswith(pref):
            pref = pref[:-1]
            if not pref:
                return ""
    return pref


def _reindent_block(lines: list[str], old_pref: str, new_pref: str) -> list[str] | None:
    out: list[str] = []
    for ln in lines:
        if not ln.strip(" \t"):
            out.append("")
            continue
        if old_pref and not ln.startswith(old_pref):
            return None
        out.append(new_pref + ln[len(old_pref) :])
    return out


def _apply_hunks_scoped_reindent(
    text: str,
    hunks: list[Any],
    active_findings: list[dict[str, Any]],
    snip_lo: int,
    snip_hi: int,
) -> tuple[str, list[dict[str, Any]], list[str]]:
    eol = "\r\n" if "\r\n" in text else "\n"
    raw_lines = text.splitlines(keepends=True)
    plain_lines = [ln.rstrip("\r\n") for ln in raw_lines]
    n_lines = len(plain_lines)
    if n_lines == 0:
        return text, [], ["Target file is empty."]

    fp_to_line: dict[str, int] = {}
    for f in active_findings:
        fp = str(f.get("fingerprint") or "")
        ln = _extract_finding_line(f)
        if fp and ln is not None:
            fp_to_line[fp] = ln

    resolved: list[tuple[int, int, str, dict[str, Any]]] = []
    errors: list[str] = []

    for idx, h in enumerate(hunks, 1):
        old_lines = h.old_code.replace("\r\n", "\n").replace("\r", "\n").splitlines()
        if not old_lines:
            errors.append(f"Hunk #{idx}: empty old_code.")
            continue
        m_len = len(old_lines)
        h_pref = _common_ws_prefix(old_lines)
        h_norm = ["" if not ln.strip(" \t") else ln[len(h_pref) :] for ln in old_lines]

        exact_hits: list[int] = []
        rel_hits: list[tuple[int, str]] = []
        for s0 in range(0, n_lines - m_len + 1):
            window = plain_lines[s0 : s0 + m_len]
            if window == old_lines:
                exact_hits.append(s0)
                continue
            w_pref = _common_ws_prefix(window)
            w_norm = ["" if not ln.strip(" \t") else ln[len(w_pref) :] for ln in window]
            if w_norm == h_norm:
                rel_hits.append((s0, w_pref))

        chosen: tuple[int, str] | None = None
        if len(exact_hits) == 1:
            chosen = (exact_hits[0], h_pref)
        elif not exact_hits and len(rel_hits) == 1:
            chosen = rel_hits[0]
        else:
            pool = [(s0, h_pref) for s0 in exact_hits] if exact_hits else rel_hits
            if not pool:
                errors.append(f"Hunk #{idx}: old_code not found (even ignoring uniform indentation).")
                continue
            t_lines = [fp_to_line[fp] for fp in (getattr(h, "finding_fingerprints", None) or []) if fp in fp_to_line]
            scoped = [c for c in pool if snip_lo <= c[0] + 1 and c[0] + m_len <= snip_hi]
            if t_lines:
                base = scoped or pool
                exact_span = [c for c in base if any(c[0] + 1 <= tl <= c[0] + m_len for tl in t_lines)]
                near = exact_span or [c for c in base if any(c[0] <= tl <= c[0] + m_len + 1 for tl in t_lines)]
                if len(near) == 1:
                    chosen = near[0]
                elif len(near) > 1:
                    start_eq = [c for c in near if (c[0] + 1) in t_lines]
                    if len(start_eq) == 1:
                        chosen = start_eq[0]
            if chosen is None and len(scoped) == 1:
                chosen = scoped[0]
            if chosen is None:
                errors.append(f"Hunk #{idx}: ambiguous match ({len(pool)} total, {len(scoped)} in L{snip_lo}-L{snip_hi}).")
                continue

        s0, w_pref = chosen
        e0 = s0 + m_len
        new_raw = h.new_code.replace("\r\n", "\n").replace("\r", "\n")
        if new_raw == "":
            repl_str = ""
        else:
            reindented = _reindent_block(new_raw.splitlines(), h_pref, w_pref)
            if reindented is None:
                errors.append(f"Hunk #{idx}: new_code indentation incompatible with base indent.")
                continue
            last_line = raw_lines[e0 - 1]
            last_eol = "\r\n" if last_line.endswith("\r\n") else ("\n" if last_line.endswith("\n") else "")
            repl_str = eol.join(reindented) + last_eol

        resolved.append((s0, e0, repl_str, {
            "index": idx,
            "rationale": h.rationale,
            "finding_fingerprints": h.finding_fingerprints,
            "reindented_to": len(w_pref),
        }))

    if errors:
        return text, [], errors

    resolved.sort(key=lambda item: item[0])
    for i in range(len(resolved) - 1):
        if resolved[i][1] > resolved[i + 1][0]:
            return text, [], [
                f"Overlapping hunk spans at L{resolved[i][0]+1}-L{resolved[i][1]} "
                f"and L{resolved[i+1][0]+1}-L{resolved[i+1][1]}."
            ]

    out_lines = list(raw_lines)
    applied_meta: list[dict[str, Any]] = []
    for s0, e0, repl_str, meta in reversed(resolved):
        out_lines[s0:e0] = [repl_str] if repl_str else []
        applied_meta.append(meta)
    applied_meta.reverse()
    return "".join(out_lines), applied_meta, []




def _strip_trailing_inline_comment(line: str, language: str) -> str:
    lang = (language or "").strip().lower()
    slash_langs = {"javascript", "js", "typescript", "ts", "jsx", "tsx", "java", "go", "rust", "c", "cpp", "csharp", "cs", "php"}
    hash_langs = {"python", "py", "yaml", "yml", "shell", "sh", "bash", "ruby", "rb", "toml", "ini"}
    check_slash = lang in slash_langs or not lang
    check_hash = lang in hash_langs or lang == "php"
    in_quote: str | None = None
    escaped = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
            i += 1
            continue
        if check_slash and ch == "/" and i + 1 < n and line[i + 1] == "/":
            if i == 0 or line[i - 1].isspace():
                return line[:i].rstrip()
        if check_hash and ch == "#":
            if i == 0 or line[i - 1].isspace():
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _find_comment_stripped_match(text: str, old_code: str, language: str) -> str | None:
    t_lines = text.splitlines()
    o_lines = [ln for ln in old_code.splitlines()]
    while o_lines and not o_lines[0].strip():
        o_lines.pop(0)
    while o_lines and not o_lines[-1].strip():
        o_lines.pop()
    if not o_lines:
        return None
    o_norm = [_strip_trailing_inline_comment(ln, language).lstrip() for ln in o_lines]
    if not any(o_norm):
        return None
    t_norm = [_strip_trailing_inline_comment(ln, language).lstrip() for ln in t_lines]
    win = len(o_norm)
    matches = []
    for i in range(0, len(t_norm) - win + 1):
        if t_norm[i : i + win] == o_norm:
            matches.append(t_lines[i : i + win])
    if len(matches) != 1:
        return None
    matched = matches[0]
    raw_stripped = [ln.strip() for ln in o_lines]
    file_stripped = [ln.strip() for ln in matched]
    if raw_stripped != file_stripped:
        return "\n".join(matched)
    return None




def _coerce_line_num(val: Any) -> int | None:
    if isinstance(val, int) and val >= 1:
        return val
    if isinstance(val, str) and val.strip().isdigit():
        n = int(val.strip())
        if n >= 1:
            return n
    return None


def _cluster_scope_bounds(
    c_min: int | None,
    c_max: int | None,
    remaining_clusters: list[dict[str, Any]],
    *,
    delta_lines: int = 0,
    margin: int = 4,
) -> tuple[int, int] | None:
    if c_min is None or c_max is None:
        return None
    scope_lo = max(1, c_min - margin)
    below_maxes = [
        rc["max_line"]
        for rc in remaining_clusters
        if isinstance(rc.get("max_line"), int) and rc["max_line"] < c_min
    ]
    if below_maxes:
        scope_lo = max(scope_lo, max(below_maxes) + 2)
    scope_hi = max(c_min, c_max + max(0, delta_lines)) + margin
    return (scope_lo, scope_hi)


def _partition_remaining_by_cluster(
    details: list[dict[str, Any]],
    bounds: tuple[int, int] | None,
    remaining_clusters: list[dict[str, Any]],
    rule_matches_fn: Any,
    *,
    margin: int = 4,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Split remaining findings into (in_scope, covered_by_later_cluster, unmatched_out_of_scope)."""
    if bounds is None:
        return list(details), [], []
    scope_lo, scope_hi = bounds
    in_scope: list[dict[str, Any]] = []
    covered_later: list[dict[str, Any]] = []
    unmatched_out: list[dict[str, Any]] = []
    for d in details:
        d_line = _coerce_line_num(d.get("line"))
        d_rid = str(d.get("rule_id") or "")
        if d_line is None or (scope_lo <= d_line <= scope_hi):
            in_scope.append(d)
            continue
        covered = False
        for rc in remaining_clusters:
            r_min = rc.get("min_line")
            r_max = rc.get("max_line")
            if not (isinstance(r_min, int) and isinstance(r_max, int)):
                continue
            if (r_min - margin) <= d_line <= (r_max + margin):
                if not d_rid or any(
                    rule_matches_fn(d_rid, str(rf.get("rule_id") or ""))
                    for rf in (rc.get("findings") or [])
                    if rf.get("rule_id")
                ):
                    covered = True
                    break
        if covered:
            covered_later.append(d)
        else:
            unmatched_out.append(d)
    return in_scope, covered_later, unmatched_out


def _process_incremental_batch(
    batch: FileBatch,
    sandbox: SandboxWorkspace,
    *,
    provider: str,
    max_retries: int,
    run_security_verify: bool,
    timeout: int,
    required_tools: set[str],
    baseline_issues: list[dict[str, Any]] | None,
    project_map: dict | None = None,
    llm_fn: Any = None,
    critic_fn: Any = None,
) -> dict[str, Any]:
    sandbox_file = sandbox.resolve_sandbox_path(batch.file_path)
    original_text = sandbox_file.read_bytes().decode("utf-8", errors="replace")
    working_text = original_text

    hint_by_key: dict[tuple[str, int | None], str] = {}
    hint_by_rule: dict[str, str] = {}
    for bi in baseline_issues or []:
        rid = str(bi.get("rule_id") or "")
        ln = bi.get("line") if isinstance(bi.get("line"), int) else None
        msg = str(bi.get("message") or "")
        if rid and msg:
            hint_by_key[(rid, ln)] = msg
            hint_by_rule.setdefault(rid, msg)

    cur_bandit_issues: list[dict[str, Any]] | None = None
    if batch.language.lower() == "python" and run_security_verify:
        cur_bandit_issues = _fast_bandit_issues(sandbox_file, sandbox.root)

    clusters = _cluster_findings(batch.findings, gap=12)
    scope_header = _extract_scope_header(original_text, batch.language)
    pm_slice = _compact_project_topology(project_map, batch.file_path) if project_map else None

    all_applied_hunks = 0
    all_skipped: list[dict[str, Any]] = []
    all_summaries: list[str] = []
    all_notes: list[str] = []
    attempt_history: list[dict[str, Any]] = []
    total_attempts = 0
    last_error = ""
    last_diff = ""
    max_cluster_attempts = max(2, max_retries + 1)
    last_full_vres: tuple[str, set[str], set[str], Any] | None = None

    for c_idx, cluster in enumerate(clusters, 1):
        c_findings: list[dict[str, Any]] = cluster["findings"]
        c_fps = {str(f.get("fingerprint") or "") for f in c_findings if f.get("fingerprint")}
        c_rules = {str(f.get("rule_id") or "") for f in c_findings if f.get("rule_id")}
        c_tools = {
            str(f.get("source_tool") or "").strip().lower()
            for f in c_findings
            if str(f.get("source_tool") or "").strip().lower() in {"semgrep", "bandit"}
        }
        use_fast_bandit = (
            batch.language.lower() == "python"
            and c_tools == {"bandit"}
            and cur_bandit_issues is not None
        )
        pending_fps = set(c_fps)
        c_min = cluster["min_line"]
        c_max = cluster["max_line"]
        needed_drops = _ig_Counter(str(f.get("rule_id") or "") for f in c_findings if f.get("rule_id"))
        c_done = False
        c_feedback = ""
        last_rejected_diff = ""
        repeat_reject_count = 0
        just_partial_committed = False
        cluster_had_partial_commit = False
        cur_full_remaining: int | None = None
        _rem_clusters = clusters[c_idx:]
        if baseline_issues is not None and c_rules:
            from .verifiers import _rule_matches as _ig_rule_matches
            _init_bounds = _cluster_scope_bounds(c_min, c_max, _rem_clusters)
            _init_matches = [
                _bi for _bi in baseline_issues
                if _bi.get("rule_id") and any(_ig_rule_matches(str(_bi.get("rule_id") or ""), _r) for _r in c_rules)
            ]
            _in_init, _, _unm_init = _partition_remaining_by_cluster(
                _init_matches, _init_bounds, _rem_clusters, _ig_rule_matches
            )
            _cnt_b = len(_in_init) + len(_unm_init)
            if _cnt_b > 0:
                cur_full_remaining = _cnt_b

        # Refresh snippet from working_text (bottom-to-top keeps earlier line numbers stable)
        for c_attempt in range(1, max_cluster_attempts + 1):
            total_attempts += 1
            active_findings = [f for f in c_findings if str(f.get("fingerprint") or "") in pending_fps]
            if not active_findings:
                c_done = True
                break

            w_lines = working_text.splitlines()
            snippet, lo, hi = _extract_snippet(working_text, c_min, c_max, batch.language)
            target_lines_txt: list[str] = []
            for f in active_findings:
                rid = str(f.get("rule_id") or "")
                tool = str(f.get("source_tool") or "")
                fp = str(f.get("fingerprint") or "")
                ln = _extract_finding_line(f)
                msg = hint_by_key.get((rid, ln)) or hint_by_rule.get(rid) or str(f.get("title") or f.get("message") or "")
                code_at = w_lines[ln - 1].strip() if (not cluster_had_partial_commit and isinstance(ln, int) and 1 <= ln <= len(w_lines)) else ""
                target_lines_txt.append(
                    f"- fingerprint={fp} | tool={tool} | rule={rid} | line={ln} | message={msg[:220]}"
                    + (f" | code_at_line: {code_at}" if code_at else "")
                )

            payload_parts = [
                f"FILE: {batch.file_path} (language={batch.language})",
                f"CLUSTER {c_idx}/{len(clusters)} (lines {lo}-{hi})",
            ]
            if scope_header:
                payload_parts.append(
                    "scope_header (read-only reference, DO NOT edit unless listed in target_findings):\n"
                    + scope_header
                )
            if pm_slice and any(_is_typically_fixable_rule(r) for r in c_rules):
                payload_parts.append("DEPLOYMENT METADATA (read-only JSON reference; NEVER use as a variable name in code ? copy literal frontend origin URL strings only): " + json.dumps(pm_slice, ensure_ascii=False))
            payload_parts.append("target_findings (fix or legitimately skip EVERY item below):\n" + "\n".join(target_lines_txt))
            payload_parts.append("code_snippet (copy old_code verbatim from here):\n" + snippet)
            if _cluster_needs_exec_skip_hint(active_findings, w_lines):
                payload_parts.append(
                    "SKIP CHECK: If a target finding above is an intentional self-exec/bootstrap guard "
                    "(e.g., os.execv/os.execl using sys.executable with no untrusted input), DO NOT edit "
                    "or remove it; return \"hunks\": [] and place its exact fingerprint in "
                    "\"skipped_fingerprints\" with a brief reason."
                )
            _active_hint_rules = {str(f.get("rule_id") or "") for f in active_findings if f.get("rule_id")} or c_rules
            for rh in _cluster_rule_hints(_active_hint_rules, working_text):
                payload_parts.append(rh)
            if c_feedback:
                _partial_note = (
                    "IMPORTANT: Earlier partial edits are ALREADY saved in code_snippet above. "
                    "Copy old_code VERBATIM from the CURRENT code_snippet above (NOT from the original file).\n"
                    if cluster_had_partial_commit and not just_partial_committed
                    else ""
                )
                payload_parts.append("PREVIOUS ATTEMPT FAILED -- fix this exact issue:\n" + _partial_note + c_feedback)
            user_msg = "\n\n".join(payload_parts)
            if just_partial_committed:
                last_rejected_diff = ""
                repeat_reject_count = 0
            c_temp = (
                0.1
                if (c_attempt == 1 or just_partial_committed)
                else min(0.75, (0.25 if c_attempt == 2 else 0.45) + 0.2 * repeat_reject_count)
            )
            just_partial_committed = False

            try:
                raw_reply = (llm_fn or call_llm)(provider, get_inc_system_prompt(batch.language), user_msg, timeout=timeout, temperature=c_temp)
                proposal = parse_and_validate_proposal(
                    raw_reply,
                    expected_file_path=batch.file_path,
                    expected_language=batch.language,
                    allowed_fingerprints=pending_fps,
                )
            except NonRetryableLLMError:
                raise
            except Exception as exc:
                last_error = f"Cluster {c_idx} LLM/JSON error: {exc}"
                attempt_history.append({"attempt": total_attempts, "cluster": c_idx, "stage": "llm_json", "error": last_error[:600]})
                c_feedback = f"{last_error}\nReturn ONLY compact valid JSON matching the exact schema."
                continue

            if not proposal.hunks and not proposal.skipped_fingerprints:
                last_error = f"Cluster {c_idx} returned neither hunks nor skipped_fingerprints."
                attempt_history.append({"attempt": total_attempts, "cluster": c_idx, "stage": "empty", "error": last_error})
                c_feedback = "You must either emit a fix hunk for the target finding(s) OR skip intentional self-exec guards with a reason."
                continue

            # Nudge once if model lazily skips a normally auto-fixable rule
            skipped_map = {
                str(s.get("fingerprint") or ""): str(s.get("reason") or "")
                for s in proposal.skipped_fingerprints
                if isinstance(s, dict) and s.get("fingerprint")
            }
            if c_attempt == 1 and skipped_map and not proposal.hunks:
                fixable_skipped = [
                    str(f.get("rule_id") or "")
                    for f in active_findings
                    if str(f.get("fingerprint") or "") in skipped_map
                    and _is_typically_fixable_rule(str(f.get("rule_id") or ""))
                ]
                if fixable_skipped:
                    last_error = f"Cluster {c_idx} skipped auto-fixable rule(s): {fixable_skipped}"
                    attempt_history.append({"attempt": total_attempts, "cluster": c_idx, "stage": "skip_nudge", "error": last_error})
                    _is_py_lang = (batch.language or "").strip().lower() in {"python", "py"}
                    _hint_ex = (
                        "(e.g., env var default for B104/CORS, logger.debug for B110)"
                        if _is_py_lang
                        else f"(using safe idioms native to {batch.language or 'this language'})"
                    )
                    c_feedback = (
                        f"Rule(s) {fixable_skipped} are normally auto-fixable with a minimal safe edit "
                        f"{_hint_ex}. Emit a fix hunk instead of skipping."
                    )
                    continue

            if proposal.hunks and skipped_map and pending_fps.issubset(skipped_map.keys()):
                proposal.hunks = []

            if not proposal.hunks and skipped_map:
                matched_skips = {fp: reason for fp, reason in skipped_map.items() if fp in pending_fps}
                if not matched_skips:
                    last_error = (
                        f"Cluster {c_idx} skipped unrecognized fingerprint(s): {sorted(skipped_map.keys())}; "
                        f"expected one of: {sorted(pending_fps)}"
                    )
                    attempt_history.append({
                        "attempt": total_attempts,
                        "cluster": c_idx,
                        "stage": "skip_invalid",
                        "error": last_error[:1000],
                    })
                    c_feedback = last_error
                    continue
                for fp, reason in matched_skips.items():
                    all_skipped.append({"fingerprint": fp, "reason": reason})
                    pending_fps.discard(fp)
                if proposal.summary:
                    all_summaries.append(proposal.summary)
                print(
                    f"[ratchet] cluster={c_idx}/{len(clusters)} rules={sorted(c_rules)} "
                    f"action=skip count={len(matched_skips)} attempt={c_attempt}",
                    file=sys.stderr,
                    flush=True,
                )
                if not pending_fps:
                    c_done = True
                    break
                continue

            candidate_text, applied_meta, hunk_errors = apply_hunks(working_text, proposal.hunks)
            if hunk_errors:
                fb_text, fb_meta, fb_errors = _apply_hunks_scoped_reindent(
                    working_text, proposal.hunks, active_findings, lo, hi
                )
                if not fb_errors:
                    candidate_text, applied_meta, hunk_errors = fb_text, fb_meta, []
                    print(
                        f"[ratchet] cluster={c_idx}/{len(clusters)} apply_fallback=scoped_reindent hunks={len(fb_meta)}",
                        file=sys.stderr, flush=True,
                    )
                else:
                    bs_text, bs_meta, bs_errors = _apply_hunks_backslash_relaxed(
                        working_text, proposal.hunks, lo, hi
                    )
                    if not bs_errors:
                        candidate_text, applied_meta, hunk_errors = bs_text, bs_meta, []
                        print(
                            f"[ratchet] cluster={c_idx}/{len(clusters)} apply_fallback=backslash_relaxed hunks={len(bs_meta)}",
                            file=sys.stderr, flush=True,
                        )
                    else:
                        hunk_errors = fb_errors
            if hunk_errors:
                hints: list[str] = []
                for h_i, h_obj in enumerate(proposal.hunks, 1):
                    if any(f"Hunk #{h_i}: old_code not found" in e for e in hunk_errors):
                        cm = _find_comment_stripped_match(working_text, h_obj.old_code, batch.language)
                        if cm:
                            hints.append(
                                f"COMMENT MISMATCH on Hunk #{h_i}: your old_code omitted trailing inline comment(s)! "
                                f"Copy these EXACT lines verbatim (including inline comments):\n{cm}"
                            )
                        else:
                            snip = find_closest_snippet(working_text, h_obj.old_code, context=3, include_line_numbers=False)
                            if snip:
                                hints.append(f"Actual verbatim code near Hunk #{h_i}:\n{snip}")
                last_error = f"Cluster {c_idx} hunk error: " + "; ".join(hunk_errors)
                h_prev = [{"old": h.old_code[:120], "fps": h.finding_fingerprints} for h in proposal.hunks[:4]]
                attempt_history.append({"attempt": total_attempts, "cluster": c_idx, "stage": "apply_hunks", "error": last_error[:600], "hunks_preview": h_prev})
                bs_tip = "\nJSON ESCAPING: every literal backslash in source code must be doubled inside JSON old_code (e.g., source \\ becomes JSON \\\\)." if "\\" in snippet else ""
                c_feedback = last_error + "\nPreserve exact leading spaces or emit ONE hunk covering the full block." + bs_tip + ("\n\n" + "\n\n".join(hints) if hints else "")
                continue

            step_diff = make_unified_diff(batch.file_path, working_text, candidate_text)
            last_diff = make_unified_diff(batch.file_path, original_text, candidate_text)
            safety_errors, safety_warnings = audit_patch_safety(
                step_diff,
                working_text,
                candidate_text,
                batch.language,
                file_path=batch.file_path,
                project_map=project_map,
                repo_root=sandbox.repo_root,
            )
            if safety_errors:
                last_error = f"Cluster {c_idx} safety error: " + "; ".join(safety_errors)
                attempt_history.append({"attempt": total_attempts, "cluster": c_idx, "stage": "safety", "error": last_error[:800], "diff_preview": step_diff[:800]})
                _nd = step_diff.strip()
                if _nd and _nd == last_rejected_diff:
                    repeat_reject_count += 1
                else:
                    repeat_reject_count = 0
                last_rejected_diff = _nd
                _rep_hdr = (
                    f"CRITICAL RETRY #{repeat_reject_count + 1}: You returned the EXACT SAME rejected edit again. "
                    "Do NOT repeat it; rewrite the replacement line following the GOOD pattern below.\n"
                    if repeat_reject_count > 0
                    else ""
                )
                _bad_lines = [
                    ln[1:].strip()
                    for ln in step_diff.splitlines()
                    if ln.startswith("+") and not ln.startswith("+++") and ln[1:].strip()
                ]
                _forb = (
                    "\nFORBIDDEN output line(s) (do NOT emit these again):\n"
                    + "\n".join(f"  - {bl[:220]}" for bl in _bad_lines[:6])
                    if _bad_lines
                    else ""
                )
                c_feedback = (
                    _rep_hdr
                    + "Your previous edit was REJECTED by the safety/API verifier (NOT applied).\n"
                    + last_error
                    + _forb
                    + "\nEmit a DIFFERENT edit that matches the GOOD pattern above."
                )
                continue

            sandbox.write_candidate(batch.file_path, candidate_text)
            active_rules = {
                str(f.get("rule_id") or "")
                for f in active_findings
                if f.get("rule_id") and str(f.get("fingerprint") or "") not in skipped_map
            }

            if use_fast_bandit and cur_bandit_issues is not None:
                syn_res = verify_file(
                    sandbox_file,
                    rel_path=batch.file_path,
                    language=batch.language,
                    target_rule_ids=set(),
                    required_tools=set(),
                    baseline_issues=None,
                    sandbox_root=sandbox.root,
                    run_security=False,
                )
                if syn_res.syntax_ok is False:
                    sandbox.write_candidate(batch.file_path, working_text)
                    last_error = f"Syntax check ({syn_res.syntax_tool}) failed: {syn_res.syntax_output}"
                    attempt_history.append({"attempt": total_attempts, "cluster": c_idx, "stage": "syntax", "error": last_error[:1000], "diff_preview": step_diff[:800]})
                    c_feedback = last_error
                    continue

                after_bandit = _fast_bandit_issues(sandbox_file, sandbox.root)
                if after_bandit is not None:
                    b_counts = _ig_Counter(i["rule_id"] for i in cur_bandit_issues if i.get("rule_id"))
                    a_counts = _ig_Counter(i["rule_id"] for i in after_bandit if i.get("rule_id"))
                    regressions = [r for r, cnt in a_counts.items() if cnt > b_counts.get(r, 0)]
                    if regressions:
                        sandbox.write_candidate(batch.file_path, working_text)
                        last_error = f"Cluster {c_idx} introduced bandit regression(s): {regressions}"
                        attempt_history.append({"attempt": total_attempts, "cluster": c_idx, "stage": "verify_fast", "error": last_error, "diff_preview": step_diff[:800]})
                        c_feedback = last_error + f"\nRejected diff:\n{step_diff[:1000]}"
                        continue

                    drops = {r: b_counts.get(r, 0) - a_counts.get(r, 0) for r in active_rules}
                    all_cleared = all(
                        (b_counts.get(r, 0) == 0) or (a_counts.get(r, 0) == 0) or (drops.get(r, 0) >= needed_drops.get(r, 1))
                        for r in active_rules
                    )
                    any_progress = any(d > 0 for d in drops.values())
                    if all_cleared:
                        working_text = candidate_text
                        cur_bandit_issues = after_bandit
                        all_applied_hunks += len(applied_meta)
                        for fp, reason in skipped_map.items():
                            if fp in pending_fps:
                                all_skipped.append({"fingerprint": fp, "reason": reason})
                        pending_fps.clear()
                        if proposal.summary:
                            all_summaries.append(proposal.summary)
                        if proposal.notes:
                            all_notes.append(proposal.notes)
                        print(
                            f"[ratchet] cluster={c_idx}/{len(clusters)} rules={sorted(active_rules)} "
                            f"action=commit hunks={len(applied_meta)} drops={drops} attempt={c_attempt}",
                            file=sys.stderr,
                            flush=True,
                        )
                        c_done = True
                        break
                    if any_progress:
                        # Monotonic ratchet: commit partial fix and retry only remaining lines
                        _delta_lines = candidate_text.count("\n") - working_text.count("\n")
                        working_text = candidate_text
                        if _delta_lines > 0:
                            c_max += _delta_lines
                        cur_bandit_issues = after_bandit
                        all_applied_hunks += len(applied_meta)
                        if proposal.summary:
                            all_summaries.append(proposal.summary)
                        just_partial_committed = True
                        cluster_had_partial_commit = True
                        for r, d in drops.items():
                            if d > 0:
                                needed_drops[r] = max(0, needed_drops.get(r, 1) - d)
                        rem_items = [i for i in after_bandit if i.get("rule_id") in active_rules]
                        c_feedback = (
                            "Partial progress saved! Do NOT revert lines already fixed. "
                            "Fix ONLY the REMAINING issue(s) still present:\n"
                            + json.dumps(rem_items[:6], ensure_ascii=False, indent=2)
                        )
                        print(
                            f"[ratchet] cluster={c_idx}/{len(clusters)} rules={sorted(active_rules)} "
                            f"action=partial_commit drops={drops} attempt={c_attempt}",
                            file=sys.stderr,
                            flush=True,
                        )
                        continue

                    sandbox.write_candidate(batch.file_path, working_text)
                    rem_items = [i for i in after_bandit if i.get("rule_id") in active_rules]
                    last_error = f"Cluster {c_idx} did not fix target finding(s): {json.dumps(rem_items[:6], ensure_ascii=False)}"
                    attempt_history.append({"attempt": total_attempts, "cluster": c_idx, "stage": "verify_fast", "error": last_error[:1000], "diff_preview": step_diff[:800]})
                    c_feedback = (
                        last_error
                        + f"\nYour diff did not remove the flagged pattern:\n{step_diff[:1000]}\n"
                        + ("If this is an intentional self-exec/bootstrap guard with no untrusted input, DO NOT edit it -- "
                           "return \"hunks\": [] and put its fingerprint in \"skipped_fingerprints\" with a reason. "
                           "Otherwise, edit the EXACT flagged line(s) shown in target_findings."
                           if not all(_is_typically_fixable_rule(r) for r in active_rules)
                           else "Edit the EXACT flagged line(s) shown in target_findings.")
                    )
                    continue

            # Full verify fallback for semgrep / non-python / bandit-unavailable clusters
            vres = verify_file(
                sandbox_file,
                rel_path=batch.file_path,
                language=batch.language,
                target_rule_ids=active_rules,
                required_tools=c_tools or required_tools,
                baseline_issues=baseline_issues,
                sandbox_root=sandbox.root,
                run_security=run_security_verify,
            )
            if vres.status == "failed":
                from .verifiers import _rule_matches as _ig_rm_scope
                _delta_lines = candidate_text.count("\n") - working_text.count("\n")
                _cand_bounds = _cluster_scope_bounds(c_min, c_max, _rem_clusters, delta_lines=_delta_lines)
                _rem_details = list(vres.targeted_remaining_details or [])
                _in_scope_rem, _covered_later_rem, _unmatched_out_rem = _partition_remaining_by_cluster(
                    _rem_details, _cand_bounds, _rem_clusters, _ig_rm_scope
                )
                _blocking_rem = _in_scope_rem + _unmatched_out_rem
                _all_rem_rules_covered = bool(_covered_later_rem) and all(
                    any(_ig_rm_scope(str(d.get("rule_id") or ""), _rr) for d in _covered_later_rem if d.get("rule_id"))
                    for _rr in (vres.targeted_remaining or [])
                )
                if (
                    vres.syntax_ok is not False
                    and not vres.new_regressions
                    and not _blocking_rem
                    and _all_rem_rules_covered
                ):
                    working_text = candidate_text
                    if _delta_lines > 0:
                        c_max += _delta_lines
                    all_applied_hunks += len(applied_meta)
                    for fp, reason in skipped_map.items():
                        if fp in pending_fps:
                            all_skipped.append({"fingerprint": fp, "reason": reason})
                    pending_fps.clear()
                    if proposal.summary:
                        all_summaries.append(proposal.summary)
                    if proposal.notes:
                        all_notes.append(proposal.notes)
                    # Do NOT set last_full_vres so final authoritative full-file verify must run
                    print(
                        f"[ratchet] cluster={c_idx}/{len(clusters)} rules={sorted(active_rules)} "
                        f"action=commit_scoped hunks={len(applied_meta)} deferred={len(_covered_later_rem)} attempt={c_attempt}",
                        file=sys.stderr,
                        flush=True,
                    )
                    c_done = True
                    break
                _rem_now = len(_blocking_rem) if _blocking_rem else None
                if (
                    vres.syntax_ok is not False
                    and not vres.new_regressions
                    and _rem_now is not None
                    and _rem_now > 0
                    and cur_full_remaining is not None
                    and _rem_now < cur_full_remaining
                ):
                    working_text = candidate_text
                    if _delta_lines > 0:
                        c_max += _delta_lines
                    cur_full_remaining = _rem_now
                    all_applied_hunks += len(applied_meta)
                    if proposal.summary:
                        all_summaries.append(proposal.summary)
                    just_partial_committed = True
                    cluster_had_partial_commit = True
                    _rem_rids = [str(d.get("rule_id") or "") for d in _blocking_rem if d.get("rule_id")]
                    if _rem_rids:
                        _pruned_fps = [
                            str(f.get("fingerprint") or "")
                            for f in active_findings
                            if f.get("fingerprint")
                            and f.get("rule_id")
                            and not any(_ig_rm_scope(_rr, str(f.get("rule_id") or "")) for _rr in _rem_rids)
                        ]
                        if len(_pruned_fps) < len(active_findings):
                            for _pfp in _pruned_fps:
                                pending_fps.discard(_pfp)
                    c_feedback = (
                        "Partial progress saved! Do NOT revert or edit lines already fixed in code_snippet. "
                        "Copy old_code VERBATIM from the updated code_snippet and fix ONLY the REMAINING issue(s) still present:\n"
                        + json.dumps(_blocking_rem[:6], ensure_ascii=False)
                    )
                    print(
                        f"[ratchet] cluster={c_idx}/{len(clusters)} rules={sorted(active_rules)} "
                        f"action=partial_commit_full remaining={_rem_now} deferred={len(_covered_later_rem)} attempt={c_attempt}",
                        file=sys.stderr,
                        flush=True,
                    )
                    continue
                sandbox.write_candidate(batch.file_path, working_text)
                parts_err: list[str] = []
                if vres.syntax_ok is False:
                    parts_err.append(f"Syntax check ({vres.syntax_tool}) failed: {vres.syntax_output}")
                _report_rem = _blocking_rem if _blocking_rem else _rem_details
                if _report_rem:
                    parts_err.append("Target findings still present: " + json.dumps(_report_rem[:6], ensure_ascii=False))
                elif vres.targeted_remaining:
                    parts_err.append(f"Target findings still present: {vres.targeted_remaining}")
                if vres.new_regression_details:
                    parts_err.append("New regressions: " + json.dumps(vres.new_regression_details[:6], ensure_ascii=False))
                elif vres.new_regressions:
                    parts_err.append(f"New regressions: {vres.new_regressions}")
                last_error = "\n".join(parts_err) or "Verification failed"
                attempt_history.append({"attempt": total_attempts, "cluster": c_idx, "stage": "verify", "error": last_error[:1200], "diff_preview": step_diff[:800]})
                _nd = step_diff.strip()
                if _nd and _nd == last_rejected_diff:
                    repeat_reject_count += 1
                    _bad_lines = [
                        ln[1:].strip()
                        for ln in step_diff.splitlines()
                        if ln.startswith("+") and not ln.startswith("+++") and ln[1:].strip()
                    ]
                    c_feedback = (
                        f"CRITICAL RETRY #{repeat_reject_count + 1}: You returned the EXACT SAME edit that failed verification. Do NOT repeat it.\n"
                        + last_error
                        + (
                            "\nFORBIDDEN output line(s) (do NOT emit these again):\n"
                            + "\n".join(f"  - {bl[:220]}" for bl in _bad_lines[:6])
                            if _bad_lines
                            else ""
                        )
                    )
                else:
                    repeat_reject_count = 0
                    _bad_lines = [
                        ln[1:].strip()
                        for ln in step_diff.splitlines()
                        if ln.startswith("+") and not ln.startswith("+++") and ln[1:].strip()
                    ]
                    c_feedback = (
                        "Your previous edit failed verification (NOT applied).\n"
                        + last_error
                        + (
                            "\nFORBIDDEN output line(s) (do NOT emit these unchanged):\n"
                            + "\n".join(f"  - {bl[:220]}" for bl in _bad_lines[:6])
                            if _bad_lines
                            else ""
                        )
                        + "\nEmit a DIFFERENT minimal edit that satisfies the verifier."
                    )
                last_rejected_diff = _nd
                continue

            working_text = candidate_text
            all_applied_hunks += len(applied_meta)
            for fp, reason in skipped_map.items():
                if fp in pending_fps:
                    all_skipped.append({"fingerprint": fp, "reason": reason})
            pending_fps.clear()
            if proposal.summary:
                all_summaries.append(proposal.summary)
            if proposal.notes:
                all_notes.append(proposal.notes)
            if batch.language.lower() == "python" and run_security_verify:
                cur_bandit_issues = _fast_bandit_issues(sandbox_file, sandbox.root)
            last_full_vres = (working_text, set(active_rules), set(c_tools or required_tools), vres)
            print(
                f"[ratchet] cluster={c_idx}/{len(clusters)} rules={sorted(active_rules)} "
                f"action=commit_full hunks={len(applied_meta)} attempt={c_attempt}",
                file=sys.stderr,
                flush=True,
            )
            c_done = True
            break

        if not c_done:
            sandbox.write_candidate(batch.file_path, original_text)
            return {
                "file_path": batch.file_path,
                "language": batch.language,
                "route": batch.route,
                "status": "needs_manual_review",
                "error": last_error or f"Cluster {c_idx} failed after {max_cluster_attempts} attempts",
                "attempts": total_attempts,
                "attempt_history": attempt_history,
                "has_diff": False,
                "last_attempt_diff": last_diff[:4000],
            }

    if working_text == original_text:
        return {
            "file_path": batch.file_path,
            "language": batch.language,
            "route": batch.route,
            "status": "skipped_by_model",
            "summary": "; ".join(all_summaries) or "All findings skipped by model.",
            "skipped_fingerprints": all_skipped,
            "notes": all_notes,
            "attempts": total_attempts,
            "has_diff": False,
        }

    # Final authoritative full-file gatekeeper (syntax + bandit + semgrep + safety audit)
    sandbox.write_candidate(batch.file_path, working_text)
    final_diff = make_unified_diff(batch.file_path, original_text, working_text)
    safety_errors, safety_warnings = audit_patch_safety(
        final_diff,
        original_text,
        working_text,
        batch.language,
        file_path=batch.file_path,
        project_map=project_map,
        repo_root=sandbox.repo_root,
    )
    skipped_fps = {str(s.get("fingerprint") or "") for s in all_skipped if s.get("fingerprint")}
    active_rules = {
        str(f.get("rule_id") or "")
        for f in batch.findings
        if f.get("rule_id") and str(f.get("fingerprint") or "") not in skipped_fps
    }
    if (
        last_full_vres is not None
        and last_full_vres[0] == working_text
        and active_rules.issubset(last_full_vres[1])
        and required_tools.issubset(last_full_vres[2])
    ):
        vres = last_full_vres[3]
        print(
            f"[ratchet] file={batch.file_path} reusing_commit_full_verify=True",
            file=sys.stderr,
            flush=True,
        )
    else:
        vres = verify_file(
            sandbox_file,
            rel_path=batch.file_path,
            language=batch.language,
            target_rule_ids=active_rules,
            required_tools=required_tools,
            baseline_issues=baseline_issues,
            sandbox_root=sandbox.root,
            run_security=run_security_verify,
        )
    if vres.status == "failed" or safety_errors:
        sandbox.write_candidate(batch.file_path, original_text)
        err_parts: list[str] = []
        if vres.syntax_ok is False:
            err_parts.append(f"Syntax check ({vres.syntax_tool}) failed: {vres.syntax_output}")
        if vres.targeted_remaining_details:
            err_parts.append("Final check remaining findings: " + json.dumps(vres.targeted_remaining_details[:10], ensure_ascii=False))
        elif vres.targeted_remaining:
            err_parts.append(f"Final check remaining rules: {vres.targeted_remaining}")
        if vres.new_regression_details:
            err_parts.append("Final check regressions: " + json.dumps(vres.new_regression_details[:10], ensure_ascii=False))
        elif vres.new_regressions:
            err_parts.append(f"Final check regressions: {vres.new_regressions}")
        err_parts.extend(safety_errors)
        final_err = "\n".join(err_parts) or "Final verification failed"
        attempt_history.append({"attempt": total_attempts, "cluster": "final", "stage": "final_verify", "error": final_err[:1500], "diff_preview": final_diff[:1200]})
        return {
            "file_path": batch.file_path,
            "language": batch.language,
            "route": batch.route,
            "status": "needs_manual_review",
            "error": final_err,
            "has_diff": False,
            "attempts": total_attempts,
            "attempt_history": attempt_history,
            "last_attempt_diff": final_diff[:4000],
        }

    diff_res = run_differential_check(
        original_text,
        working_text,
        batch.language,
        file_path=batch.file_path,
    )
    if diff_res.tested_functions or diff_res.status in {"mismatch", "error"}:
        print(
            f"[diff] file={batch.file_path} stage=final "
            f"status={diff_res.status} tested={len(diff_res.tested_functions)} "
            f"benign={diff_res.benign_cases_run} adv={diff_res.adversarial_cases_run} "
            f"mismatches={len(diff_res.mismatches)}",
            file=sys.stderr,
            flush=True,
        )
    if diff_res.status == "mismatch":
        sandbox.write_candidate(batch.file_path, original_text)
        if hasattr(sandbox, "diffs"):
            sandbox.diffs.pop(batch.file_path, None)
        diff_err = diff_res.format_feedback()
        attempt_history.append(
            {
                "attempt": total_attempts,
                "cluster": "final",
                "stage": "differential",
                "error": diff_err[:1500],
                "diff_preview": final_diff[:1200],
                "differential": diff_res.to_dict(),
            }
        )
        return {
            "file_path": batch.file_path,
            "language": batch.language,
            "route": batch.route,
            "status": "needs_manual_review",
            "error": diff_err,
            "has_diff": False,
            "differential": diff_res.to_dict(),
            "attempts": total_attempts,
            "attempt_history": attempt_history,
            "last_attempt_diff": final_diff[:4000],
        }
    if diff_res.status == "error":
        safety_warnings = list(safety_warnings)
        safety_warnings.append(
            f"Differential check error: {'; '.join(diff_res.notes[:2]) or 'unknown'}"
        )

    critic_res = None
    critic_notes: list[str] = []
    from .critic import critic_enabled, critic_fail_open, review_patch
    if critic_fn is not None or critic_enabled():
        critic_res = review_patch(
            file_path=batch.file_path,
            language=batch.language,
            diff_text=final_diff,
            findings=batch.findings,
            provider=provider,
            project_map=project_map,
            project_context=getattr(batch, "project_context", None),
            skipped_fingerprints=all_skipped,
            llm_fn=critic_fn,
        )
        print(
            f"[critic] file={batch.file_path} stage=final "
            f"verdict={critic_res.verdict} issues={len(critic_res.issues)}",
            file=sys.stderr,
            flush=True,
        )
        if critic_res.rejected or (critic_res.verdict == "error" and not critic_fail_open()):
            sandbox.write_candidate(batch.file_path, original_text)
            if hasattr(sandbox, "diffs"):
                sandbox.diffs.pop(batch.file_path, None)
            critic_err = (
                critic_res.format_feedback()
                if critic_res.rejected
                else f"Independent critic error (fail-closed): {critic_res.error}"
            )
            stage_name = "critic" if critic_res.rejected else "critic_error"
            attempt_history.append(
                {
                    "attempt": total_attempts,
                    "cluster": "final",
                    "stage": stage_name,
                    "error": critic_err[:1500],
                    "diff_preview": final_diff[:1200],
                    "critic": critic_res.to_dict(),
                }
            )
            return {
                "file_path": batch.file_path,
                "language": batch.language,
                "route": batch.route,
                "status": "needs_manual_review",
                "error": critic_err,
                "has_diff": False,
                "critic": critic_res.to_dict(),
                "differential": diff_res.to_dict(),
                "attempts": total_attempts,
                "attempt_history": attempt_history,
                "last_attempt_diff": final_diff[:4000],
            }
        if critic_res.verdict == "error":
            safety_warnings = list(safety_warnings)
            safety_warnings.append(
                f"Independent critic unavailable ({critic_res.error}); proceeding fail-open."
            )
        elif critic_res.approved and critic_res.issues:
            critic_notes.extend(f"Critic note: {msg}" for msg in critic_res.issues)

    final_status = vres.status
    if safety_warnings and final_status in {"full_verified", "security_only_verified"}:
        final_status = "verified_with_warnings"
    elif all_skipped and final_status == "full_verified":
        final_status = "partial_verified"

    sandbox.record_diff(batch.file_path, final_diff)
    result_obj = {
        "file_path": batch.file_path,
        "language": batch.language,
        "route": batch.route,
        "status": final_status,
        "summary": "; ".join(all_summaries) if all_summaries else "Incremental remediation verified.",
        "confidence": "high" if not safety_warnings else "medium",
        "hunks_applied": all_applied_hunks,
        "skipped_fingerprints": all_skipped,
        "required_tools": sorted(required_tools),
        "syntax_tool": vres.syntax_tool,
        "security_tool": vres.security_tool,
        "findings_before": vres.findings_before,
        "findings_after": vres.findings_after,
        "review_warnings": safety_warnings,
        "notes": [n for n in (all_notes + vres.notes + critic_notes) if n],
        "attempts": total_attempts,
        "has_diff": True,
        "differential": diff_res.to_dict(),
    }
    if critic_res is not None:
        result_obj["critic"] = critic_res.to_dict()
    return result_obj
