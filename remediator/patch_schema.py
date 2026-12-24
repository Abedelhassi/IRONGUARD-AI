from __future__ import annotations

import difflib
import json
import re
from dataclasses import dataclass, field
from typing import Any

from .context_slicer import restore_redacted, validate_redaction_preservation

_THINK_TAG_RE = re.compile(r"<think>[\s\S]*?</think>", re.IGNORECASE)
_FENCE_RE = re.compile(r"^```[A-Za-z0-9_-]*\s*\n([\s\S]*?)\n```\s*$")


@dataclass
class PatchHunk:
    old_code: str
    new_code: str
    rationale: str
    finding_fingerprints: list[str] = field(default_factory=list)


@dataclass
class FilePatchProposal:
    file_path: str
    language: str
    summary: str
    confidence: str
    hunks: list[PatchHunk]
    skipped_fingerprints: list[dict[str, str]] = field(default_factory=list)
    notes: str = ""


def extract_json_object(raw_text: str) -> dict[str, Any]:
    if not raw_text or not raw_text.strip():
        raise ValueError("Empty LLM response.")
    cleaned = _THINK_TAG_RE.sub("", raw_text).strip()
    m = _FENCE_RE.match(cleaned)
    if m:
        cleaned = m.group(1).strip()

    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start == -1 or end <= start:
        raise ValueError("No valid JSON object found in LLM response.")
    parsed = json.loads(cleaned[start : end + 1])
    if not isinstance(parsed, dict):
        raise ValueError("Top-level JSON value must be an object.")
    return parsed


def parse_and_validate_proposal(
    raw_text: str,
    *,
    expected_file_path: str,
    expected_language: str,
    allowed_fingerprints: set[str],
) -> FilePatchProposal:
    data = extract_json_object(raw_text)

    summary = str(data.get("summary") or "").strip()
    confidence = str(data.get("confidence") or "medium").strip().lower()
    if confidence not in {"high", "medium", "low"}:
        confidence = "medium"
    notes = str(data.get("notes") or "").strip()

    raw_hunks = data.get("hunks")
    if not isinstance(raw_hunks, list):
        raise ValueError("Field 'hunks' must be a list.")

    hunks: list[PatchHunk] = []
    for idx, rh in enumerate(raw_hunks, 1):
        if not isinstance(rh, dict):
            raise ValueError(f"Hunk #{idx} must be an object.")
        old_code = rh.get("old_code")
        new_code = rh.get("new_code")
        if not isinstance(old_code, str) or not old_code:
            raise ValueError(
                f"Hunk #{idx} missing non-empty string 'old_code' "
                f"(got type={type(old_code).__name__}, keys={sorted(rh.keys())})."
            )
        if not isinstance(new_code, str):
            raise ValueError(
                f"Hunk #{idx} missing string 'new_code' "
                f"(got type={type(new_code).__name__}, keys={sorted(rh.keys())}; "
                "use empty string "" for deletions, never null)."
            )
        if old_code == new_code:
            continue
        rationale = str(rh.get("rationale") or "").strip()
        fps_raw = rh.get("finding_fingerprints") or []
        fps = [str(fp) for fp in fps_raw if str(fp) in allowed_fingerprints]
        hunks.append(
            PatchHunk(
                old_code=old_code,
                new_code=new_code,
                rationale=rationale,
                finding_fingerprints=fps,
            )
        )

    skipped: list[dict[str, str]] = []
    raw_skipped = data.get("skipped_fingerprints") or []
    if isinstance(raw_skipped, list):
        for rs in raw_skipped:
            if isinstance(rs, dict) and rs.get("fingerprint"):
                skipped.append(
                    {
                        "fingerprint": str(rs["fingerprint"]),
                        "reason": str(rs.get("reason") or "skipped_by_model"),
                    }
                )

    return FilePatchProposal(
        # Always trust caller-vetted relative path, never LLM-supplied path
        file_path=expected_file_path,
        language=expected_language,
        summary=summary,
        confidence=confidence,
        hunks=hunks,
        skipped_fingerprints=skipped,
        notes=notes,
    )


def _detect_eol(text: str) -> str:
    crlf = text.count("\r\n")
    lf = text.replace("\r\n", "").count("\n")
    return "\r\n" if crlf > lf else "\n"


def apply_hunks(
    original_text: str,
    hunks: list[PatchHunk],
    *,
    redaction_map: dict[str, str] | None = None,
) -> tuple[str, list[dict[str, Any]], list[str]]:
    rmap = redaction_map or {}
    eol = _detect_eol(original_text)
    updated = original_text
    applied: list[dict[str, Any]] = []
    errors: list[str] = []

    for idx, h in enumerate(hunks, 1):
        # Refuse to drop or alter unrelated redacted secrets
        red_err = validate_redaction_preservation(h.old_code, h.new_code, rmap)
        if red_err:
            errors.append(f"Hunk #{idx}: {red_err}")
            continue

        old_real = restore_redacted(h.old_code, rmap)
        new_real = restore_redacted(h.new_code, rmap)

        count = updated.count(old_real)
        matched_old = old_real
        matched_new = new_real

        if count == 0:
            # Align line endings to dominant EOL of original file and retry exact match
            old_norm = old_real.replace("\r\n", "\n").replace("\n", eol)
            new_norm = new_real.replace("\r\n", "\n").replace("\n", eol)
            count = updated.count(old_norm)
            if count == 1:
                matched_old = old_norm
                matched_new = new_norm

        if count == 0:
            # Safe fallback: unique match ignoring ONLY trailing whitespace/EOL (leading indent stays strict)
            span = _find_unique_rstrip_span(updated, old_real)
            if span is not None:
                start_i, end_i = span
                repl = new_real
                if eol == "\r\n" and ("\n" in repl or "\r" in repl):
                    repl = repl.replace("\r\n", "\n").replace("\r", "\n").replace("\n", eol)
                updated = updated[:start_i] + repl + updated[end_i:]
                applied.append(
                    {
                        "index": idx,
                        "rationale": h.rationale,
                        "finding_fingerprints": h.finding_fingerprints,
                    }
                )
                continue

        if count == 0:
            # Safe fallback: unique multi-line match with a uniform leading-indent shift
            reind = _find_unique_reindented_span(updated, old_real, new_real)
            if reind is not None:
                start_i, end_i, repl, indent_delta = reind
                if eol == "\r\n" and ("\n" in repl or "\r" in repl):
                    repl = repl.replace("\r\n", "\n").replace("\r", "\n").replace("\n", eol)
                updated = updated[:start_i] + repl + updated[end_i:]
                applied.append(
                    {
                        "index": idx,
                        "rationale": h.rationale,
                        "finding_fingerprints": h.finding_fingerprints,
                        "indent_adjusted": indent_delta,
                    }
                )
                continue

        if count == 0:
            errors.append(f"Hunk #{idx}: old_code not found verbatim in file.")
            continue
        if count > 1:
            errors.append(
                f"Hunk #{idx}: old_code matched {count} times (ambiguous); include more surrounding lines."
            )
            continue

        pos = updated.find(matched_old)
        indent_delta = 0
        if eol == "\r\n" and ("\n" in matched_new or "\r" in matched_new):
            matched_new = matched_new.replace("\r\n", "\n").replace("\r", "\n").replace("\n", eol)
        if matched_old and "\n" not in matched_old.rstrip("\r\n") and "\r" not in matched_old.rstrip("\r\n"):
            line_start = updated.rfind("\n", 0, pos) + 1
            prefix = updated[line_start:pos]
            if prefix and all(ch in " \t" for ch in prefix):
                parts = matched_new.splitlines(keepends=True)
                if len(parts) > 1:
                    rebuilt = [parts[0]]
                    for part in parts[1:]:
                        if part.rstrip("\r\n").strip(" \t"):
                            rebuilt.append(prefix + part)
                        else:
                            rebuilt.append(part)
                    matched_new = "".join(rebuilt)
                    indent_delta = len(prefix)

        updated = updated[:pos] + matched_new + updated[pos + len(matched_old) :]
        meta: dict[str, Any] = {
            "index": idx,
            "rationale": h.rationale,
            "finding_fingerprints": h.finding_fingerprints,
        }
        if indent_delta:
            meta["indent_adjusted"] = indent_delta
        applied.append(meta)

    return updated, applied, errors


def make_unified_diff(file_path: str, before_text: str, after_text: str) -> str:
    before_lines = before_text.splitlines(keepends=True)
    after_lines = after_text.splitlines(keepends=True)
    raw = difflib.unified_diff(
        before_lines,
        after_lines,
        fromfile=f"a/{file_path}",
        tofile=f"b/{file_path}",
    )
    out: list[str] = []
    for line in raw:
        if line.endswith("\n"):
            out.append(line)
        else:
            out.append(line + "\n\\ No newline at end of file\n")
    return "".join(out)


def _find_unique_rstrip_span(text: str, needle: str) -> tuple[int, int] | None:
    """Match needle ignoring only trailing horizontal whitespace and EOL, strictly if unique."""
    src_lines = text.splitlines(keepends=True)
    nd_lines = [ln.rstrip(" \t\r\n") for ln in needle.splitlines()]
    if not nd_lines:
        return None
    if len(nd_lines) > len(src_lines):
        return None

    offsets: list[int] = [0]
    for ln in src_lines:
        offsets.append(offsets[-1] + len(ln))
    src_cmp = [ln.rstrip(" \t\r\n") for ln in src_lines]

    n = len(nd_lines)
    hits: list[tuple[int, int]] = []
    for i in range(len(src_cmp) - n + 1):
        if src_cmp[i : i + n] == nd_lines:
            start = offsets[i]
            end = offsets[i + n]
            if not needle.endswith(("\n", "\r")):
                end_line = src_lines[i + n - 1]
                if end_line.endswith("\r\n"):
                    end -= 2
                elif end_line.endswith("\n"):
                    end -= 1
            hits.append((start, end))
            if len(hits) > 1:
                return None
    return hits[0] if len(hits) == 1 else None


def _leading_ws(line: str) -> str:
    return line[: len(line) - len(line.lstrip(" \t"))]


def _find_unique_reindented_span(
    text: str, needle: str, replacement: str
) -> tuple[int, int, str, int] | None:
    """Match a multi-line needle allowing ONLY a uniform leading-indent shift, strictly if unique.

    Returns (start_offset, end_offset, adjusted_replacement, indent_delta_chars) or None.
    """
    src_lines = text.splitlines(keepends=True)
    nd_lines = [ln.rstrip(" \t\r\n") for ln in needle.splitlines()]
    if not nd_lines or len(nd_lines) > len(src_lines):
        return None
    non_empty = [ln.lstrip(" \t") for ln in nd_lines if ln]
    if not non_empty:
        return None
    if len(non_empty) == 1 and len(non_empty[0]) < 30:
        return None

    offsets: list[int] = [0]
    for ln in src_lines:
        offsets.append(offsets[-1] + len(ln))
    src_cmp = [ln.rstrip(" \t\r\n") for ln in src_lines]
    nd_stripped = [ln.lstrip(" \t") for ln in nd_lines]

    n = len(nd_lines)
    hits: list[tuple[int, int, str, str, int]] = []
    for i in range(len(src_cmp) - n + 1):
        cand_lines = src_cmp[i : i + n]
        if [ln.lstrip(" \t") for ln in cand_lines] != nd_stripped:
            continue

        mode: str | None = None
        pad: str | None = None
        ok = True
        for sln, nln in zip(cand_lines, nd_lines, strict=True):
            if not sln:
                continue
            sws = _leading_ws(sln)
            nws = _leading_ws(nln)
            if sws == nws:
                ok = False
                break
            if nws.startswith(sws):
                cur_mode = "strip"
                cur_pad = nws[len(sws) :]
            elif sws.startswith(nws):
                cur_mode = "prepend"
                cur_pad = sws[len(nws) :]
            else:
                ok = False
                break
            if not cur_pad or any(ch not in " \t" for ch in cur_pad):
                ok = False
                break
            if mode is None:
                mode = cur_mode
                pad = cur_pad
            elif cur_mode != mode or cur_pad != pad:
                ok = False
                break

        if not ok or mode is None or pad is None:
            continue

        start = offsets[i]
        end = offsets[i + n]
        if not needle.endswith(("\n", "\r")):
            end_line = src_lines[i + n - 1]
            if end_line.endswith("\r\n"):
                end -= 2
            elif end_line.endswith("\n"):
                end -= 1

        delta = len(pad) if mode == "prepend" else -len(pad)
        hits.append((start, end, mode, pad, delta))
        if len(hits) > 1:
            return None

    if len(hits) != 1:
        return None

    start, end, mode, pad, delta = hits[0]
    if not replacement:
        return start, end, "", delta

    out_parts: list[str] = []
    for part in replacement.splitlines(keepends=True):
        core = part.rstrip("\r\n")
        ending = part[len(core) :]
        if not core.strip(" \t"):
            out_parts.append(part)
            continue
        if mode == "strip":
            if not core.startswith(pad):
                return None
            out_parts.append(core[len(pad) :] + ending)
        else:
            out_parts.append(pad + core + ending)

    return start, end, "".join(out_parts), delta


def find_closest_snippet(text: str, old_code: str, context: int = 3, *, include_line_numbers: bool = False) -> str:
    """Return a short verbatim snippet from text closest to old_code (unnumbered by default)."""
    src_lines = text.splitlines()
    if not src_lines:
        return ""
    probe_candidates = [ln.strip() for ln in old_code.splitlines() if ln.strip()]
    if not probe_candidates:
        return ""
    probe = max(probe_candidates, key=len)

    best_idx = -1
    best_ratio = 0.0
    for i, ln in enumerate(src_lines):
        cand = ln.strip()
        if not cand:
            continue
        ratio = difflib.SequenceMatcher(None, probe, cand).ratio()
        if ratio > best_ratio:
            best_ratio = ratio
            best_idx = i
    if best_idx == -1 or best_ratio < 0.45:
        return ""
    lo = max(0, best_idx - context)
    hi = min(len(src_lines), best_idx + context + 1)
    if include_line_numbers:
        return "\n".join(f"{ln_no:4d}: {src_lines[ln_no - 1]}" for ln_no in range(lo + 1, hi + 1))
    return "\n".join(src_lines[lo:hi])
