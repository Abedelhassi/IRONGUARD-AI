"""Independent patch critic (Phase 3C).

Evaluates a candidate unified diff using ONLY:
  - redacted diff text
  - compact target findings metadata
  - compact project_topology / project_context slices
  - explicitly skipped fingerprints with reasons

Never receives the remediation agent's chat history, chain-of-thought, or plan.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .context_slicer import _compact_project_topology, redact_secrets
from .llm_clients import call_llm
from .patch_schema import extract_json_object

_MAX_DIFF_CHARS = 8000
_MAX_ISSUES = 10
_MAX_ISSUE_CHARS = 400
_MAX_FINDINGS = 30
_LINE_SUFFIX_RE = re.compile(r":(\d+)(?::\d+)?$")

CRITIC_SYSTEM_PROMPT = """You are an independent application security patch critic.
You have NOT seen the fixer's conversation or reasoning. Judge ONLY the provided redacted unified diff against the target findings and project metadata.

Return ONLY one valid JSON object matching this exact schema (no markdown fences, no prose):
{
  "verdict": "approve" | "reject",
  "issues": ["specific concrete defect referencing diff line or symbol"],
  "summary": "one short sentence summarizing your judgment"
}

Reject ("verdict": "reject") ONLY for concrete defects:
1. Logic regressions or broken runtime behavior (swallowed work, dropped startup/business logic, changed parsing/return semantics, undefined identifiers, or broken imports/syntax).
2. Topology or default-value mistakes (e.g., backend CORS default using the backend's own port instead of the frontend origin in project_topology; hardcoded localhost/127.0.0.1 with no env-var override where production needs configuration; literal '*' or '0.0.0.0' fallback left in place).
3. Non-fixes or cheat edits (equally flagged replacement APIs, suppression comments like nosemgrep/nosec/noqa/eslint-disable/@ts-ignore, or removed/modified <REDACTED_SECRET_N> tokens).
4. Unnecessary churn or unrelated code changes outside target findings.

Do NOT reject:
- Intentional trusted self-exec bootstrap guards (e.g., B606/B607 calling os.execv/os.execl with sys.executable) that appear in skipped_fingerprints with a clear rationale.
- Clean minimal fixes simply because wording or style could be prettier.

If you reject, provide concrete, actionable items in "issues". If you approve, keep "issues" empty (or only brief non-blocking notes).
"""


def _env_flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name, "").strip().lower()
    if not raw:
        return default
    return raw in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, *, min_value: int = 5, max_value: int = 300) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
    except ValueError:
        return default
    return max(min_value, min(max_value, val))


def critic_enabled() -> bool:
    """Return True when the independent patch critic gate is enabled via env."""
    return _env_flag("REMEDIATOR_CRITIC_ENABLED", default=False)


def critic_fail_open() -> bool:
    """Return True when critic transport/parse errors degrade to warnings instead of blocking."""
    return _env_flag("REMEDIATOR_CRITIC_FAIL_OPEN", default=True)


def _finding_line(finding: dict[str, Any]) -> int | None:
    for key in ("start_line", "line"):
        val = finding.get(key)
        if isinstance(val, int) and val > 0:
            return val
    loc = str(finding.get("location") or "")
    m = _LINE_SUFFIX_RE.search(loc)
    if m:
        try:
            ln = int(m.group(1))
            return ln if ln > 0 else None
        except ValueError:
            return None
    return None


@dataclass(frozen=True)
class CriticResult:
    verdict: str  # "approve" | "reject" | "error" | "skipped"
    issues: list[str] = field(default_factory=list)
    summary: str = ""
    provider: str = ""
    raw_reply: str = ""
    error: str | None = None

    @property
    def approved(self) -> bool:
        return self.verdict == "approve"

    @property
    def rejected(self) -> bool:
        return self.verdict == "reject"

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "issues": list(self.issues),
            "summary": self.summary,
            "provider": self.provider,
            "error": self.error,
        }

    def format_feedback(self) -> str:
        lines = ["Independent patch critic REJECTED the candidate diff."]
        if self.summary:
            lines.append(f"Critic summary: {self.summary}")
        if self.issues:
            lines.append("Issues to fix before approval:")
            for idx, item in enumerate(self.issues, 1):
                lines.append(f"  {idx}. {item}")
        return "\n".join(lines)


def build_critic_payload(
    *,
    file_path: str,
    language: str,
    diff_text: str,
    findings: list[dict[str, Any]],
    project_map: dict[str, Any] | None = None,
    project_context: dict[str, Any] | None = None,
    skipped_fingerprints: list[dict[str, Any]] | None = None,
    max_diff_chars: int = _MAX_DIFF_CHARS,
) -> dict[str, Any]:
    """Build a strictly isolated, secret-redacted payload for the critic."""
    truncated = len(diff_text) > max_diff_chars
    diff_slice = diff_text[:max_diff_chars] if truncated else diff_text
    redacted_diff, _ = redact_secrets(diff_slice)

    compact_findings: list[dict[str, Any]] = []
    for f in findings[:_MAX_FINDINGS]:
        if not isinstance(f, dict):
            continue
        compact_findings.append(
            {
                "fingerprint": str(f.get("fingerprint") or ""),
                "rule_id": str(f.get("rule_id") or ""),
                "source_tool": str(f.get("source_tool") or ""),
                "severity": str(f.get("adjusted_severity") or f.get("severity") or ""),
                "line": _finding_line(f),
                "message": str(f.get("message") or "")[:300],
            }
        )

    compact_skips: list[dict[str, str]] = []
    for item in (skipped_fingerprints or [])[:_MAX_FINDINGS]:
        if isinstance(item, dict) and item.get("fingerprint"):
            compact_skips.append(
                {
                    "fingerprint": str(item.get("fingerprint") or ""),
                    "reason": str(item.get("reason") or "")[:250],
                }
            )

    payload: dict[str, Any] = {
        "file_path": file_path,
        "language": language,
        "diff": redacted_diff,
        "diff_truncated": truncated,
        "target_findings": compact_findings,
    }
    if compact_skips:
        payload["skipped_fingerprints"] = compact_skips
    if isinstance(project_context, dict) and project_context:
        ctx_dump = json.dumps(project_context, ensure_ascii=False)
        if len(ctx_dump) <= 2000:
            payload["project_context"] = project_context
    if project_map:
        topo = _compact_project_topology(project_map, file_path)
        if topo:
            payload["project_topology"] = topo
    return payload


def _normalize_issues(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    for item in raw:
        if isinstance(item, str):
            text = item.strip()
        elif isinstance(item, dict):
            text = str(item.get("issue") or item.get("message") or item.get("reason") or "").strip()
        else:
            text = str(item).strip()
        if text:
            out.append(text[:_MAX_ISSUE_CHARS])
        if len(out) >= _MAX_ISSUES:
            break
    return out


def parse_critic_reply(raw_reply: str, *, provider: str = "") -> CriticResult:
    """Strictly parse a critic JSON reply into a CriticResult."""
    parsed = extract_json_object(raw_reply)
    if not isinstance(parsed, dict):
        raise ValueError("Critic response must be a JSON object.")

    verdict = str(parsed.get("verdict") or "").strip().lower()
    if verdict not in {"approve", "reject"}:
        raise ValueError(f"Invalid critic verdict {verdict!r}; expected 'approve' or 'reject'.")

    summary = str(parsed.get("summary") or "").strip()[:400]
    issues = _normalize_issues(parsed.get("issues"))
    if verdict == "reject" and not issues:
        issues = [summary or "Critic rejected the diff without listing specific issues."]

    return CriticResult(
        verdict=verdict,
        issues=issues,
        summary=summary,
        provider=provider,
        raw_reply=(raw_reply or "")[:1500],
    )


def review_patch(
    *,
    file_path: str,
    language: str,
    diff_text: str,
    findings: list[dict[str, Any]],
    provider: str = "",
    project_map: dict[str, Any] | None = None,
    project_context: dict[str, Any] | None = None,
    skipped_fingerprints: list[dict[str, Any]] | None = None,
    llm_fn: Callable[[str, str, int], str] | None = None,
    timeout: int | None = None,
) -> CriticResult:
    """Run an independent critic review of a candidate diff. Never raises on LLM/parse failures."""
    eff_provider = (os.getenv("REMEDIATOR_CRITIC_PROVIDER", "").strip() or provider.strip()).lower()
    if not diff_text or not diff_text.strip():
        return CriticResult(verdict="skipped", summary="Empty diff; nothing to review.", provider=eff_provider)
    if llm_fn is None and (not eff_provider or eff_provider == "dry-run"):
        return CriticResult(verdict="skipped", summary="Dry-run or missing critic provider.", provider=eff_provider)

    eff_timeout = timeout if (isinstance(timeout, int) and timeout > 0) else _env_int("REMEDIATOR_CRITIC_TIMEOUT_SEC", 60)
    payload = build_critic_payload(
        file_path=file_path,
        language=language,
        diff_text=diff_text,
        findings=findings,
        project_map=project_map,
        project_context=project_context,
        skipped_fingerprints=skipped_fingerprints,
    )
    user_prompt = (
        "Review this redacted unified diff against target_findings and project_topology "
        "and return your JSON verdict:\n"
        + json.dumps(payload, ensure_ascii=False)
    )

    raw_reply = ""
    try:
        if llm_fn is not None:
            raw_reply = llm_fn(CRITIC_SYSTEM_PROMPT, user_prompt, eff_timeout)
        else:
            raw_reply = call_llm(
                eff_provider,
                CRITIC_SYSTEM_PROMPT,
                user_prompt,
                timeout=eff_timeout,
                temperature=0.0,
            )
        return parse_critic_reply(raw_reply, provider=eff_provider)
    except Exception as exc:
        return CriticResult(
            verdict="error",
            issues=[],
            summary="Critic evaluation failed.",
            provider=eff_provider,
            raw_reply=(raw_reply or "")[:1500],
            error=f"{type(exc).__name__}: {str(exc)[:350]}",
        )
