from __future__ import annotations

import argparse
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from .context_slicer import FileBatch, _compact_project_topology, batch_to_prompt_payload, build_file_batches
from .critic import critic_enabled, critic_fail_open, review_patch
from .deterministic_fixers import apply_deterministic_fixes, is_fully_deterministic
from .differential import run_differential_check
from .feedback_store import (
    append_jsonl,
    build_feedback_records,
    feedback_enabled,
    feedback_jsonl_path,
)
from .incremental_runner import (
    _cluster_findings as _cluster_findings,
)
from .incremental_runner import (
    _cluster_rule_hints,
    _extract_finding_line,
    _process_incremental_batch,
    _should_use_incremental,
)
from .llm_clients import (
    NonRetryableLLMError,
    _load_dotenv_if_present,
    call_llm,
    override_ollama_config,
)
from .patch_schema import apply_hunks, find_closest_snippet, make_unified_diff, parse_and_validate_proposal
from .policy import classify_findings
from .prompts import _INC_SYSTEM_PROMPT as _INC_SYSTEM_PROMPT
from .prompts import SYSTEM_PROMPT
from .sandbox import SandboxWorkspace, export_artifacts, rollback_from_backup
from .verifiers import _rule_matches, audit_patch_safety, available_tools_for, run_security_scan, verify_file


def _process_agent_batch(
    batch: FileBatch,
    sandbox: SandboxWorkspace,
    *,
    provider: str,
    run_security_verify: bool,
    timeout: int,
    required_tools: set[str],
    baseline_issues: list[dict[str, Any]] | None,
    project_map: dict | None = None,
) -> dict[str, Any]:
    from .agent_tools import AgentWorkspace, run_agent_loop

    sandbox_file = sandbox.resolve_sandbox_path(batch.file_path)
    original_text = sandbox_file.read_bytes().decode("utf-8", errors="strict")

    compact_findings = []
    for f in batch.findings:
        compact_findings.append({
            "fingerprint": str(f.get("fingerprint") or ""),
            "rule_id": str(f.get("rule_id") or ""),
            "source_tool": str(f.get("source_tool") or ""),
            "severity": str(f.get("adjusted_severity") or f.get("severity") or ""),
            "line": _extract_finding_line(f),
            "message": str(f.get("message") or "")[:400],
        })
    from .context_slicer import redact_secrets

    raw_lines = original_text.replace("\r\n", "\n").splitlines()
    windows: list[tuple[int, int]] = []
    if raw_lines:
        windows.append((1, min(18, len(raw_lines))))
        for f in batch.findings:
            ln = _extract_finding_line(f)
            if isinstance(ln, int) and 1 <= ln <= len(raw_lines):
                windows.append((max(1, ln - 10), min(len(raw_lines), ln + 10)))
    windows.sort()
    merged_win: list[tuple[int, int]] = []
    for s, e in windows:
        if merged_win and s <= merged_win[-1][1] + 2:
            merged_win[-1] = (merged_win[-1][0], max(merged_win[-1][1], e))
        else:
            merged_win.append((s, e))
    target_snippets: list[dict[str, Any]] = []
    snip_chars = 0
    for s, e in merged_win:
        seg = "\n".join(raw_lines[s - 1 : e])
        try:
            seg, _ = redact_secrets(seg)
        except Exception:
            pass
        if snip_chars + len(seg) > 6500:
            break
        target_snippets.append({"start_line": s, "end_line": e, "code": seg})
        snip_chars += len(seg)

    brief_obj: dict[str, Any] = {
        "target_file": batch.file_path,
        "total_lines": len(raw_lines),
        "findings": compact_findings,
        "target_snippets": target_snippets,
        "project_context": batch.project_context,
        "guidance": (
            "target_snippets already contain exact unnumbered source code around every finding. "
            "Step 1 (PLAN): do at most ONE read_file call if you need extra lines (never grep the filename), then immediately call enter_act naming each rule_id and action (edit or skip). "
            "Step 2 (ACT): do NOT re-read lines already in target_snippets and do NOT call enter_act again. "
            + (
                "Process PENDING_FINDINGS: skip_finding for intentional self-exec guards (B606/B607), edit_file with exact verbatim code (no line numbers) for fixable findings, call verify_sandbox, then finish."
                if (batch.language or "").strip().lower() in {"python", "py"}
                else "Process PENDING_FINDINGS: edit_file with exact verbatim code (no line numbers) using only valid idioms for this language for fixable findings, call verify_sandbox, then finish."
            )
        ),
    }
    if project_map:
        pm_slice = _compact_project_topology(project_map, batch.file_path)
        if pm_slice:
            brief_obj["project_topology"] = pm_slice

    ws = AgentWorkspace(
        sandbox=sandbox,
        primary_file=batch.file_path,
        language=batch.language,
        target_findings=batch.findings,
        allowed_write_files={batch.file_path},
        required_tools=required_tools,
        baseline_issues=baseline_issues,
        project_map=project_map,
        run_security_verify=run_security_verify,
    )
    ws.original_texts[batch.file_path] = original_text
    ws.critic_provider = provider

    try:
        max_steps = max(4, min(int(os.getenv("REMEDIATOR_AGENT_MAX_STEPS", "12")), 30))
    except ValueError:
        max_steps = 12

    def _llm(sys_p: str, usr_p: str, to: int) -> str:
        return call_llm(provider, sys_p, usr_p, timeout=to, temperature=0.1)

    res = run_agent_loop(
        workspace=ws,
        llm_fn=_llm,
        task_brief=json.dumps(brief_obj, ensure_ascii=False),
        max_steps=max_steps,
        timeout=timeout,
    )

    if res.get("status") == "needs_manual_review":
        sandbox.write_candidate(batch.file_path, original_text)
        sandbox.diffs.pop(batch.file_path, None)
        res["has_diff"] = False
    elif res.get("status") == "skipped":
        sandbox.write_candidate(batch.file_path, original_text)
        sandbox.diffs.pop(batch.file_path, None)
        res["has_diff"] = False

    raw_skips = res.get("skipped_fingerprints") or {}
    skips_list = (
        [{"fingerprint": k, "reason": v} for k, v in raw_skips.items()]
        if isinstance(raw_skips, dict)
        else list(raw_skips)
    )
    warnings = list(res.get("safety_warnings") or res.get("review_warnings") or [])
    out: dict[str, Any] = {
        "file_path": batch.file_path,
        "language": batch.language,
        "route": "agent_plan_act",
        "status": res.get("status", "needs_manual_review"),
        "summary": str(res.get("summary") or ""),
        "plan": str(res.get("plan") or ""),
        "skipped_fingerprints": skips_list,
        "required_tools": sorted(required_tools),
        "syntax_tool": res.get("syntax_tool"),
        "security_tool": res.get("security_tool"),
        "findings_before": res.get("findings_before"),
        "findings_after": res.get("findings_after"),
        "review_warnings": warnings,
        "notes": [str(res.get("plan"))] if res.get("plan") else [],
        "attempts": int(res.get("attempts") or 0),
        "has_diff": bool(res.get("has_diff")),
        "event_log": list(res.get("event_log") or []),
    }
    if res.get("error"):
        out["error"] = str(res["error"])
    if res.get("last_attempt_diff"):
        out["last_attempt_diff"] = str(res["last_attempt_diff"])
    _ws_diff = getattr(ws, "last_differential_result", None)
    if _ws_diff is not None:
        out["differential"] = _ws_diff.to_dict()
    _ws_critic = getattr(ws, "last_critic_result", None)
    if _ws_critic is not None:
        out["critic"] = _ws_critic.to_dict()
    return out


def _process_single_batch(
    batch: FileBatch,
    sandbox: SandboxWorkspace,
    *,
    provider: str,
    max_retries: int,
    run_security_verify: bool,
    timeout: int,
 project_map: dict | None = None ) -> dict[str, Any]:
    tools_info = available_tools_for(batch.language, batch.file_path)
    target_rules = {str(f.get("rule_id") or "") for f in batch.findings if f.get("rule_id")}
    required_tools = {
        str(f.get("source_tool") or "").strip().lower()
        for f in batch.findings
        if str(f.get("source_tool") or "").strip().lower() in {"semgrep", "bandit"}
    }
    allowed_fps = set(batch.fingerprints)

    if provider == "dry-run":
        return {
            "file_path": batch.file_path,
            "language": batch.language,
            "route": batch.route,
            "status": "dry_run_ready",
            "findings_count": len(batch.findings),
            "is_full_file": batch.is_full_file,
            "total_lines": batch.total_lines,
            "slices_count": len(batch.slices),
            "redactions_applied": batch.redaction_count,
            "verifiers_available": tools_info,
            "required_tools": sorted(required_tools),
            "missing_tools": sorted(required_tools - set(tools_info["security_tools"])),
            "attempts": 0,
        }

    sandbox_file = sandbox.resolve_sandbox_path(batch.file_path)
    original_text = sandbox_file.read_bytes().decode("utf-8", errors="replace")

    baseline_issues: list[dict[str, Any]] | None = None
    b_tools: list[str] = []
    if run_security_verify:
        b_issues, b_tools = run_security_scan(sandbox_file, batch.language, work_cwd=sandbox.root)
        if b_tools:
            baseline_issues = b_issues

    b_tools_norm = {t.strip().lower() for t in b_tools if t and t.strip()}
    if (
        run_security_verify
        and baseline_issues is not None
        and required_tools
        and target_rules
        and required_tools.issubset(b_tools_norm)
        and not any(
            _rule_matches(str(it.get("rule_id") or ""), tr)
            for it in baseline_issues
            for tr in target_rules
        )
    ):
        print(
            f"[already_fixed] file={batch.file_path} tools={sorted(b_tools_norm)} "
            f"baseline_issues={len(baseline_issues)} target_rules={len(target_rules)}",
            file=sys.stderr,
            flush=True,
        )
        return {
            "file_path": batch.file_path,
            "language": batch.language,
            "route": batch.route,
            "status": "already_fixed",
            "summary": "Target rule(s) no longer detected by baseline security scan; skipped LLM edit.",
            "confidence": "high",
            "hunks_applied": 0,
            "skipped_fingerprints": [],
            "required_tools": sorted(required_tools),
            "syntax_tool": tools_info.get("syntax_tool"),
            "security_tool": "+".join(b_tools),
            "findings_before": len(baseline_issues),
            "findings_after": len(baseline_issues),
            "review_warnings": [],
            "notes": ["baseline_already_clean"],
            "attempts": 0,
            "has_diff": False,
        }

    if os.getenv("REMEDIATOR_MODE", "").strip().lower() == "agent":
        return _process_agent_batch(
            batch,
            sandbox,
            provider=provider,
            run_security_verify=run_security_verify,
            timeout=timeout,
            required_tools=required_tools,
            baseline_issues=baseline_issues,
            project_map=project_map,
        )

    if _should_use_incremental(provider, batch):
        return _process_incremental_batch(
            batch,
            sandbox,
            provider=provider,
            max_retries=max_retries,
            run_security_verify=run_security_verify,
            timeout=timeout,
            required_tools=required_tools,
            baseline_issues=baseline_issues,
            project_map=project_map,
        llm_fn=call_llm, )

    base_payload = batch_to_prompt_payload(batch)
    if project_map:
        _pm_slice = _compact_project_topology(project_map, batch.file_path)
        if _pm_slice:
            base_payload["project_topology"] = _pm_slice
    ctx = (
        base_payload.get("project_context")
        or base_payload.get("app_context")
        or getattr(batch, "project_context", None)
        or getattr(batch, "app_context", None)
        or {}
    )
    if isinstance(ctx, dict) and ctx:
        base_payload.setdefault("project_context", ctx)
        disabled_feats = sorted(k for k, v in ctx.items() if v is False)
        enabled_feats = sorted(k for k, v in ctx.items() if v is True)
        if disabled_feats or enabled_feats:
            base_payload["feature_constraints"] = {
                "disabled_features": disabled_feats,
                "enabled_features": enabled_feats,
                "rule": (
                    "Strictly honor disabled_features and enabled_features. "
                    "If a finding involves a feature listed in disabled_features, "
                    "do NOT preserve or conditionally wrap that feature?remove or disable "
                    "the flagged directive/header cleanly. Follow the full mitigation text "
                    "inside scanner_hints[].message."
                ),
            }
    if baseline_issues:
        relevant_hints = [
            {
                "tool": it.get("tool"),
                "rule_id": it.get("rule_id"),
                "line": it.get("line"),
                "message": it.get("message"),
            }
            for it in baseline_issues
            if it.get("rule_id")
        ]
        if relevant_hints:
            base_payload["scanner_hints"] = relevant_hints[:20]

    checklist_suffix = ""
    if batch.findings:
        items_txt = "\n".join(
            f"- fingerprint={f.get('fingerprint')} | tool={f.get('source_tool')} "
            f"| rule={f.get('rule_id')} | line={f.get('start_line') or f.get('location')}"
            for f in batch.findings
        )
        _is_py_batch = (batch.language or "").strip().lower() in {"python", "py"}
        _py_exec_rules = (
            "2. B104 (0.0.0.0 bind): bind to os.getenv(\"HOST\", \"127.0.0.1\") ? NEVER keep literal '0.0.0.0' as fallback. Verify os is imported.\n"
            "3. B606 (intentional os.execv/os.execl bootstrap guard): DO NOT edit or remove the function or exec call; "
            "put its exact fingerprint in skipped_fingerprints with a brief reason.\n"
            "4. B110 (try/except/pass): keep the try/except block intact and replace ONLY `pass` with "
            "`logger.debug(\"<short message>\", exc_info=True)` if logger is defined (or logging.debug(...)). "
            "Do NOT skip B110 and do NOT delete cleanup calls.\n"
            "5. Wildcard CORS ('*'): load allowed origins from os.getenv(...) without '*' as default.\n"
            "6. Emit ONE separate hunk in `hunks` for EACH fixable rule/location (e.g., B110, CORS, B104); "
            "do NOT skip B104 when an env-var default fixes it, and do NOT stop after only one hunk. "
            "Keep JSON compact (no long prose)."
            if _is_py_batch
            else (
                f"2. Use ONLY valid syntax and built-in/existing APIs for {batch.language or 'this language'} "
                "(never insert Python code like `logger.debug(..., exc_info=True)` or `os.getenv(...)`).\n"
                "3. Emit ONE separate hunk in `hunks` for EACH fixable rule/location; do NOT stop after only one hunk. "
                "Keep JSON compact (no long prose)."
            )
        )
        checklist_suffix = (
            "\n\nREQUIRED CHECKLIST (EVERY item below MUST be fixed in hunks[].finding_fingerprints "
            "OR placed in skipped_fingerprints with a reason):\n"
            + items_txt
            + "\n\nCRITICAL EXECUTION RULES:\n"
            "1. Keep each hunk SMALL (only the affected lines plus 2-3 verbatim context lines copied with exact indentation). "
            "Never rewrite whole functions or copy unrelated code.\n"
            + _py_exec_rules
        )

    _batch_rules = {str(f.get("rule_id") or "") for f in (batch.findings or []) if f.get("rule_id")}
    _rule_hints = _cluster_rule_hints(_batch_rules, original_text) if _batch_rules else []
    if _rule_hints:
        checklist_suffix += "\n\n" + "\n\n".join(_rule_hints)

    feedback = ""
    last_verify_fb = ""
    last_error = ""
    last_diff = ""
    attempt_history: list[dict[str, Any]] = []

    for attempt in range(1, max_retries + 2):
        user_msg = (
            "Generate a single coherent JSON remediation patch for all findings in this file. "
            "Read scanner_hints[].message completely and strictly obey feature_constraints and project_topology (never bind to another service's port; on backend CORS defaults allow frontend/target origins, not the backend's own port) "
            "(do not preserve features listed in disabled_features):\n"
            + json.dumps(base_payload, ensure_ascii=False)
            + checklist_suffix
        )
        if feedback:
            user_msg += (
                "\n\nPrevious attempt FAILED verification. Do NOT repeat the same patch; "
                "change your approach to satisfy the exact verifier feedback below:\n"
                + feedback
            )

        try:
            raw_reply = call_llm(provider, SYSTEM_PROMPT, user_msg, timeout=timeout)
            proposal = parse_and_validate_proposal(
                raw_reply,
                expected_file_path=batch.file_path,
                expected_language=batch.language,
                allowed_fingerprints=allowed_fps,
            )
        except NonRetryableLLMError:
            raise
        except Exception as exc:
            raw_prev = str(locals().get('raw_reply') or '')[:300]
            last_error = f"LLM/JSON error: {exc}"
            entry = {"attempt": attempt, "stage": "llm_json", "error": last_error[:600]}
            if raw_prev:
                entry["raw_preview"] = raw_prev
            attempt_history.append(entry)
            json_err_fb = (
                f"{last_error}\n"
                "Your previous reply was truncated or invalid JSON. Keep hunks SHORT and COMPACT.\n"
                "Return ONLY a single valid JSON object matching this exact schema (all hunk values must be strings, never null):\n"
                '{"summary": "...", "confidence": "high|medium|low", '
                '"hunks": [{"old_code": "exact verbatim text", "new_code": "replacement string", "rationale": "...", "finding_fingerprints": ["..."]}], '
                '"skipped_fingerprints": [{"fingerprint": "...", "reason": "..."}], "notes": "..."}'
            )
            feedback = (
                f"{json_err_fb}\n\nPrior verifier failure (you MUST still fix ALL of these):\n{last_verify_fb}"
                if last_verify_fb
                else json_err_fb
            )
            continue

        if not proposal.hunks:
            return {
                "file_path": batch.file_path,
                "language": batch.language,
                "route": batch.route,
                "status": "skipped_by_model",
                "summary": proposal.summary,
                "skipped_fingerprints": proposal.skipped_fingerprints,
                "notes": proposal.notes,
                "attempts": attempt,
            }

        patched_text, applied_meta, hunk_errors = apply_hunks(
            original_text,
            proposal.hunks,
            redaction_map=batch.redaction_map,
        )
        if hunk_errors:
            hints: list[str] = []
            failed_hunks: list[dict[str, Any]] = []
            for h_i, h_obj in enumerate(proposal.hunks, 1):
                is_not_found = any(f"Hunk #{h_i}: old_code not found" in e for e in hunk_errors)
                is_err = is_not_found or any(f"Hunk #{h_i}:" in e for e in hunk_errors)
                snip = (
                    find_closest_snippet(original_text, h_obj.old_code, context=3, include_line_numbers=False)
                    if is_not_found
                    else ""
                )
                if snip:
                    hints.append(
                        f"Actual verbatim code near Hunk #{h_i} (copy exact lines and indentation below):\n{snip}"
                    )
                if is_err and len(failed_hunks) < 4:
                    failed_hunks.append(
                        {
                            "hunk": h_i,
                            "old_code_preview": h_obj.old_code[:300],
                            "closest_preview": snip[:300] if snip else "",
                        }
                    )
            last_error = "Hunk application errors:\n- " + "\n- ".join(hunk_errors)
            entry = {"attempt": attempt, "stage": "apply_hunks", "error": last_error[:800]}
            if failed_hunks:
                entry["failed_hunks"] = failed_hunks
            attempt_history.append(entry)
            hunk_fb = last_error + ("\n\n" + "\n\n".join(hints) if hints else "")
            feedback = (
                f"{hunk_fb}\n\nPrior verifier failure (you MUST still fix ALL of these):\n{last_verify_fb}"
                if last_verify_fb
                else hunk_fb
            )
            continue

        sandbox.write_candidate(batch.file_path, patched_text)
        skipped_fps = {
            str(s.get("fingerprint") or "")
            for s in proposal.skipped_fingerprints
            if isinstance(s, dict) and s.get("fingerprint")
        }
        active_rules = {
            str(f.get("rule_id") or "")
            for f in batch.findings
            if f.get("rule_id") and str(f.get("fingerprint") or "") not in skipped_fps
        }
        attempt_diff = make_unified_diff(batch.file_path, original_text, patched_text)
        safety_errors, safety_warnings = audit_patch_safety(
            attempt_diff,
            original_text,
            patched_text,
            batch.language,
            file_path=batch.file_path,
            project_map=project_map,
        )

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

        soft_retry = bool(safety_warnings) and attempt <= max_retries
        if vres.status == "failed" or safety_errors or soft_retry:
            last_diff = attempt_diff
            # Restore untouched file in sandbox before next retry
            sandbox.write_candidate(batch.file_path, original_text)
            details: list[str] = []
            if vres.syntax_ok is False:
                details.append(f"Syntax check ({vres.syntax_tool}) failed: {vres.syntax_output}")
            if vres.targeted_remaining_details:
                details.append(
                    "Target findings still present after applying your patch:\n"
                    + json.dumps(vres.targeted_remaining_details[:10], ensure_ascii=False, indent=2)
                )
                _orig_lines = original_text.splitlines()
                _seen_lines: set[int] = set()
                _snips: list[str] = []
                for _rd in vres.targeted_remaining_details[:6]:
                    _ln = _rd.get("line")
                    if isinstance(_ln, int) and _ln >= 1 and _ln not in _seen_lines:
                        _seen_lines.add(_ln)
                        _s = max(0, _ln - 6)
                        _e = min(len(_orig_lines), _ln + 6)
                        _snips.append(
                            f"--- Exact code from ORIGINAL unpatched file around {_rd.get('rule_id')} "
                            f"(line ~{_ln}; previous patch was rolled back -- copy old_code verbatim from here!) ---\n"
                            + "\n".join(_orig_lines[_s:_e])
                        )
                if _snips:
                    details.append("\n\n".join(_snips))
            elif vres.targeted_remaining:
                details.append(f"Target findings still present: {vres.targeted_remaining}")
            if vres.new_regression_details:
                details.append(
                    "New security regressions introduced by your patch:\n"
                    + json.dumps(vres.new_regression_details[:10], ensure_ascii=False, indent=2)
                )
            elif vres.new_regressions:
                details.append(f"New security regressions introduced: {vres.new_regressions}")
            if safety_errors:
                details.extend(safety_errors)
            if soft_retry:
                details.append("Behavior-preservation warning (please fix):\n- " + "\n- ".join(safety_warnings))
            last_error = "\n".join(details) or "Verification failed"
            print(
                f"[attempt] #{attempt} file={batch.file_path} hunks={len(proposal.hunks)} "
                f"applied={len(applied_meta)} skipped={len(skipped_fps)} "
                f"remaining_rules={sorted(vres.targeted_remaining)} "
                f"remaining_count={len(vres.targeted_remaining_details)}",
                file=sys.stderr,
                flush=True,
            )
            attempt_history.append(
                {
                    "attempt": attempt,
                    "stage": "verify",
                    "summary": proposal.summary,
                    "hunks_count": len(proposal.hunks),
                    "skipped_count": len(skipped_fps),
                    "skipped_fingerprints": sorted(skipped_fps),
                    "diff_preview": attempt_diff[:1200],
                    "error": last_error[:1500],
                }
            )
            feedback = (
                "Your previous patch was incomplete. KEEP every hunk from the previous diff that already "
                "fixed a resolved finding (do NOT drop it), fix any error noted below, AND ADD minimal hunks "
                "for EVERY remaining finding snippet shown below:\n"
                f"{attempt_diff[:2000]}\n\n"
                f"Verifier output:\n{last_error}"
            )
            last_verify_fb = feedback
            continue

        diff_res = run_differential_check(
            original_text,
            patched_text,
            batch.language,
            file_path=batch.file_path,
        )
        if diff_res.tested_functions or diff_res.status in {"mismatch", "error"}:
            print(
                f"[diff] file={batch.file_path} attempt={attempt} "
                f"status={diff_res.status} tested={len(diff_res.tested_functions)} "
                f"benign={diff_res.benign_cases_run} adv={diff_res.adversarial_cases_run} "
                f"mismatches={len(diff_res.mismatches)}",
                file=sys.stderr,
                flush=True,
            )
        if diff_res.status == "mismatch":
            sandbox.write_candidate(batch.file_path, original_text)
            last_diff = attempt_diff
            last_error = diff_res.format_feedback()
            attempt_history.append(
                {
                    "attempt": attempt,
                    "stage": "differential",
                    "summary": proposal.summary,
                    "hunks_count": len(proposal.hunks),
                    "skipped_count": len(skipped_fps),
                    "skipped_fingerprints": sorted(skipped_fps),
                    "diff_preview": attempt_diff[:1200],
                    "error": last_error[:1500],
                    "differential": diff_res.to_dict(),
                }
            )
            feedback = (
                "Your previous patch passed syntax and security checks, but the differential behavior test "
                "FAILED (output diverged on valid input or timed out). Preserve exact behavior on valid inputs "
                "without reintroducing the security vulnerability:\n"
                f"{attempt_diff[:2500]}\n\n"
                f"{last_error}"
            )
            last_verify_fb = feedback
            continue
        if diff_res.status == "error":
            safety_warnings = list(safety_warnings)
            safety_warnings.append(
                f"Differential check error: {'; '.join(diff_res.notes[:2]) or 'unknown'}"
            )

        critic_res = None
        critic_notes: list[str] = []
        if critic_enabled():
            critic_res = review_patch(
                file_path=batch.file_path,
                language=batch.language,
                diff_text=attempt_diff,
                findings=batch.findings,
                provider=provider,
                project_map=project_map,
                project_context=(ctx if isinstance(ctx, dict) else None),
                skipped_fingerprints=proposal.skipped_fingerprints,
            )
            print(
                f"[critic] file={batch.file_path} attempt={attempt} "
                f"verdict={critic_res.verdict} issues={len(critic_res.issues)}",
                file=sys.stderr,
                flush=True,
            )
            if critic_res.rejected:
                sandbox.write_candidate(batch.file_path, original_text)
                last_diff = attempt_diff
                last_error = critic_res.format_feedback()
                attempt_history.append(
                    {
                        "attempt": attempt,
                        "stage": "critic",
                        "summary": proposal.summary,
                        "hunks_count": len(proposal.hunks),
                        "skipped_count": len(skipped_fps),
                        "skipped_fingerprints": sorted(skipped_fps),
                        "diff_preview": attempt_diff[:1200],
                        "error": last_error[:1500],
                        "critic": critic_res.to_dict(),
                    }
                )
                feedback = (
                    "Your previous patch passed syntax/security checks, but the independent patch critic "
                    "rejected it. Fix every critic issue below without dropping resolved fixes or adding regressions:\n"
                    f"{attempt_diff[:2500]}\n\n"
                    f"{last_error}"
                )
                last_verify_fb = feedback
                continue
            if critic_res.verdict == "error":
                if critic_fail_open():
                    safety_warnings = list(safety_warnings)
                    safety_warnings.append(
                        f"Independent critic unavailable ({critic_res.error}); proceeding fail-open."
                    )
                else:
                    sandbox.write_candidate(batch.file_path, original_text)
                    last_diff = attempt_diff
                    last_error = f"Independent critic error (fail-closed): {critic_res.error}"
                    attempt_history.append(
                        {
                            "attempt": attempt,
                            "stage": "critic_error",
                            "summary": proposal.summary,
                            "diff_preview": attempt_diff[:1200],
                            "error": last_error[:1500],
                            "critic": critic_res.to_dict(),
                        }
                    )
                    return {
                        "file_path": batch.file_path,
                        "language": batch.language,
                        "route": batch.route,
                        "status": "needs_manual_review",
                        "error": last_error,
                        "critic": critic_res.to_dict(),
                        "attempts": attempt,
                        "attempt_history": attempt_history,
                        "last_attempt_diff": attempt_diff[:4000],
                    }
            elif critic_res.approved and critic_res.issues:
                critic_notes.extend(f"Critic note: {msg}" for msg in critic_res.issues)

        final_status = vres.status
        if safety_warnings and final_status in {"full_verified", "security_only_verified"}:
            final_status = "verified_with_warnings"
        elif proposal.skipped_fingerprints and final_status == "full_verified":
            final_status = "partial_verified"

        diff_text = attempt_diff
        sandbox.record_diff(batch.file_path, diff_text)
        result_obj = {
            "file_path": batch.file_path,
            "language": batch.language,
            "route": batch.route,
            "status": final_status,
            "summary": proposal.summary,
            "confidence": proposal.confidence,
            "hunks_applied": len(applied_meta),
            "skipped_fingerprints": proposal.skipped_fingerprints,
            "required_tools": sorted(required_tools),
            "syntax_tool": vres.syntax_tool,
            "security_tool": vres.security_tool,
            "findings_before": vres.findings_before,
            "findings_after": vres.findings_after,
            "review_warnings": safety_warnings,
            "notes": [n for n in ([proposal.notes] + vres.notes + critic_notes) if n],
            "attempts": attempt,
            "has_diff": bool(diff_text),
            "differential": diff_res.to_dict(),
        }
        if critic_res is not None:
            result_obj["critic"] = critic_res.to_dict()
        return result_obj

    return {
        "file_path": batch.file_path,
        "language": batch.language,
        "route": batch.route,
        "status": "needs_manual_review",
        "error": last_error,
        "attempts": max_retries + 1,
        "attempt_history": attempt_history,
        "last_attempt_diff": last_diff[:4000],
    }


import sys as _ig_sys


def _run_batch_entry(
    batch: FileBatch,
    sandbox: SandboxWorkspace,
    *,
    provider: str,
    max_retries: int,
    run_security_verify: bool,
    timeout: int,
    project_map: dict | None = None,
    app_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    effective_ctx = app_context if isinstance(app_context, dict) else batch.project_context

    if provider == "dry-run":
        res = _process_single_batch(
            batch,
            sandbox,
            provider=provider,
            max_retries=max_retries,
            run_security_verify=run_security_verify,
            timeout=timeout,
            project_map=project_map,
        )
        try:
            orig_bytes = sandbox.resolve_repo_path(batch.file_path).read_bytes()
            orig_txt = orig_bytes.decode("utf-8", errors="replace")
            det = apply_deterministic_fixes(
                file_path=batch.file_path,
                text=orig_txt,
                findings=batch.findings,
                app_context=effective_ctx,
            )
            full_det = det.changed and set(batch.fingerprints) <= set(det.applied_fingerprints)
            res["deterministic_ready"] = bool(full_det)
            res["deterministic_rules"] = det.applied_rules if full_det else []
        except Exception:
            res["deterministic_ready"] = False
            res["deterministic_rules"] = []
        return res

    sandbox_file = sandbox.resolve_sandbox_path(batch.file_path)
    original_text = sandbox_file.read_bytes().decode("utf-8", errors="replace")
    det = apply_deterministic_fixes(
        file_path=batch.file_path,
        text=original_text,
        findings=batch.findings,
        app_context=effective_ctx,
    )
    if det.changed and set(batch.fingerprints) <= set(det.applied_fingerprints):
        target_rules = {str(f.get("rule_id") or "") for f in batch.findings if f.get("rule_id")}
        required_tools = {
            str(f.get("source_tool") or "").strip().lower()
            for f in batch.findings
            if str(f.get("source_tool") or "").strip().lower() in {"semgrep", "bandit"}
        }
        diff_text = make_unified_diff(batch.file_path, original_text, det.new_text)
        safety_errors, safety_warnings = audit_patch_safety(
            diff_text,
            original_text,
            det.new_text,
            batch.language,
            file_path=batch.file_path,
            project_map=project_map,
        )
        if not safety_errors:
            sandbox.write_candidate(batch.file_path, det.new_text)
            vres = verify_file(
                sandbox_file,
                rel_path=batch.file_path,
                language=batch.language,
                target_rule_ids=target_rules,
                required_tools=required_tools,
                baseline_issues=None,
                sandbox_root=sandbox.root,
                run_security=run_security_verify,
            )
            if vres.status != "failed":
                final_status = vres.status
                if safety_warnings and final_status in {"full_verified", "security_only_verified"}:
                    final_status = "verified_with_warnings"
                sandbox.record_diff(batch.file_path, diff_text)
                print(
                    f"[deterministic] file={batch.file_path} status={final_status} "
                    f"rules={det.applied_rules} findings={vres.findings_before}->{vres.findings_after} llm_calls=0",
                    file=sys.stderr,
                    flush=True,
                )
                return {
                    "file_path": batch.file_path,
                    "language": batch.language,
                    "route": batch.route,
                    "status": final_status,
                    "summary": "; ".join(det.summaries) or "Applied deterministic security fix.",
                    "confidence": "high",
                    "hunks_applied": 1,
                    "skipped_fingerprints": [],
                    "required_tools": sorted(required_tools),
                    "syntax_tool": vres.syntax_tool,
                    "security_tool": vres.security_tool,
                    "findings_before": vres.findings_before,
                    "findings_after": vres.findings_after,
                    "review_warnings": safety_warnings,
                    "notes": ["deterministic_fixer"] + list(vres.notes),
                    "attempts": 0,
                    "has_diff": bool(diff_text),
                    "provider_used": "deterministic",
                    "llm_calls": 0,
                }
            sandbox.write_candidate(batch.file_path, original_text)
            print(
                f"[deterministic] fallback_to_llm file={batch.file_path} status=verify_failed",
                file=sys.stderr,
                flush=True,
            )
        else:
            print(
                f"[deterministic] fallback_to_llm file={batch.file_path} safety_errors={safety_errors}",
                file=sys.stderr,
                flush=True,
            )

    return _process_single_batch(
        batch,
        sandbox,
        provider=provider,
        max_retries=max_retries,
        run_security_verify=run_security_verify,
        timeout=timeout,
        project_map=project_map,
    )


def run_batch_remediation(
    *,
    repo_root: Path,
    findings: list[dict[str, Any]],
    app_context: dict[str, Any] | None = None,
    coverage_warnings: list[dict[str, Any]] | None = None,
    provider: str = "dry-run",
    output_dir: Path | None = None,
    max_retries: int = 2,
    max_workers: int = 1,
    include_dependencies: bool = True,
    run_security_verify: bool = True,
    apply_changes: bool = False,
    auto_yes: bool = False,
    keep_sandbox: bool = False,
    timeout: int = 120,
    only_files: list[str] | None = None,
    max_batches: int | None = None,
    project_map: dict | None = None,
    escalate_ollama_model: str | None = None,
    escalate_ollama_ctx: int | None = None,
) -> dict[str, Any]:
    buckets = classify_findings(findings, coverage_warnings=coverage_warnings)
    eligible = list(buckets["auto_fix"])
    if include_dependencies:
        eligible.extend(buckets["dependency_policy"])

    findings_by_file: dict[str, list[dict[str, Any]]] = {}
    for _it in eligible:
        _fp = _it.get("file_path")
        _f = _it.get("finding")
        if _fp and isinstance(_f, dict):
            findings_by_file.setdefault(_fp, []).append(_f)

    batches, unreadable = build_file_batches(repo_root, eligible, app_context=app_context)
    if only_files:
        wanted: set[str] = set()
        for _p in only_files:
            _s = _p.strip().replace("\\", "/")
            while _s.startswith("./") or _s.startswith("/"):
                _s = _s[2:] if _s.startswith("./") else _s[1:]
            if _s:
                wanted.add(_s)
        batches = [b for b in batches if b.file_path in wanted]
    if max_batches is not None and max_batches > 0:
        batches = batches[:max_batches]
    sandbox = SandboxWorkspace(repo_root)
    results: list[dict[str, Any]] = []
    backup_dir_str: str | None = None
    applied_files: list[str] = []

    det_candidate_files = sum(
        1 for b in batches
        if is_fully_deterministic(b.file_path, findings_by_file.get(b.file_path, []), app_context=app_context)
    )
    det_fixed_files = 0
    det_fixed_findings = 0
    llm_batches = list(batches)

    try:
        if provider != "dry-run" and batches:
            sandbox.stage_files([b.file_path for b in batches])
            llm_batches = []
            for b in batches:
                b_findings = findings_by_file.get(b.file_path, [])
                if not is_fully_deterministic(b.file_path, b_findings, app_context=app_context):
                    llm_batches.append(b)
                    continue
                sf = sandbox.resolve_sandbox_path(b.file_path)
                if not sf.is_file():
                    llm_batches.append(b)
                    continue
                orig_bytes = sf.read_bytes()
                try:
                    orig_text = orig_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    llm_batches.append(b)
                    continue
                det = apply_deterministic_fixes(
                    b.file_path,
                    orig_text,
                    b_findings,
                    app_context=app_context,
                )
                if not (det.handled and det.changed and det.diff_text):
                    llm_batches.append(b)
                    continue
                sandbox.write_candidate(b.file_path, det.patched_text)
                safety_errors, safety_warnings = audit_patch_safety(
                    det.diff_text,
                    orig_text,
                    det.patched_text,
                    b.language,
                    file_path=b.file_path,
                    project_map=project_map,
                )
                if safety_errors:
                    sf.write_bytes(orig_bytes)
                    sandbox.candidate_texts.pop(b.file_path, None)
                    llm_batches.append(b)
                    continue
                vres = verify_file(
                    sf,
                    rel_path=b.file_path,
                    language=b.language,
                    target_rule_ids=set(det.target_rule_ids),
                    required_tools={"semgrep"},
                    run_security=run_security_verify,
                )
                sec_failed = (
                    run_security_verify
                    and (
                        vres.security_ok is False
                        or bool(vres.targeted_remaining)
                        or bool(vres.new_regressions)
                    )
                )
                if sec_failed or vres.syntax_ok is False:
                    sf.write_bytes(orig_bytes)
                    sandbox.candidate_texts.pop(b.file_path, None)
                    llm_batches.append(b)
                    continue
                diff_res = run_differential_check(
                    orig_text,
                    det.patched_text,
                    b.language,
                    file_path=b.file_path,
                )
                if diff_res.tested_functions or diff_res.status in {"mismatch", "error"}:
                    print(
                        f"[diff] file={b.file_path} stage=deterministic "
                        f"status={diff_res.status} tested={len(diff_res.tested_functions)} "
                        f"mismatches={len(diff_res.mismatches)}",
                        file=sys.stderr,
                        flush=True,
                    )
                if diff_res.status == "mismatch":
                    sf.write_bytes(orig_bytes)
                    sandbox.candidate_texts.pop(b.file_path, None)
                    llm_batches.append(b)
                    continue
                if diff_res.status == "error":
                    safety_warnings = list(safety_warnings)
                    safety_warnings.append(
                        f"Differential check error: {'; '.join(diff_res.notes[:2]) or 'unknown'}"
                    )
                final_status = vres.status
                if safety_warnings and final_status in {"full_verified", "security_only_verified"}:
                    final_status = "verified_with_warnings"
                sandbox.record_diff(b.file_path, det.diff_text)
                det_fixed_files += 1
                det_fixed_findings += len(b_findings)
                results.append(
                    {
                        "file_path": b.file_path,
                        "language": b.language,
                        "route": b.route,
                        "status": final_status,
                        "summary": det.summary,
                        "confidence": "high" if not safety_warnings else "medium",
                        "has_diff": True,
                        "deterministic": True,
                        "provider": "deterministic",
                        "fixer_ids": det.fixer_ids,
                        "required_tools": ["semgrep"],
                        "syntax_tool": vres.syntax_tool,
                        "security_tool": vres.security_tool,
                        "findings_before": vres.findings_before if vres.findings_before is not None else len(b_findings),
                        "findings_after": vres.findings_after,
                        "safety_warnings": safety_warnings,
                        "attempts": 1,
                        "differential": diff_res.to_dict(),
                    }
                )

        ready_statuses = {
            "full_verified",
            "security_only_verified",
            "partial_verified",
            "syntax_only_verified",
            "unverified",
        }
        aborted_error: str | None = None
        eff_esc_model = (
            escalate_ollama_model
            if escalate_ollama_model is not None
            else os.getenv("OLLAMA_ESCALATE_MODEL", "")
        ).strip()
        if escalate_ollama_ctx is not None and escalate_ollama_ctx > 0:
            eff_esc_ctx = int(escalate_ollama_ctx)
        else:
            try:
                eff_esc_ctx = int(os.getenv("OLLAMA_ESCALATE_NUM_CTX", "8192"))
            except ValueError:
                eff_esc_ctx = 8192
        primary_ollama_model = os.getenv("OLLAMA_MODEL", "qwen2.5-coder:7b").strip()
        use_escalation = (
            provider.strip().lower() == "ollama"
            and bool(eff_esc_model)
            and eff_esc_model != primary_ollama_model
            and bool(llm_batches)
        )
        orig_bytes_by_file: dict[str, bytes] = {}
        if use_escalation:
            for b in llm_batches:
                sf_orig = sandbox.resolve_sandbox_path(b.file_path)
                if sf_orig.is_file():
                    orig_bytes_by_file[b.file_path] = sf_orig.read_bytes()

        def _make_abort_entry(b: FileBatch, msg: str, *, attempts: int) -> dict[str, Any]:
            return {
                "file_path": b.file_path,
                "language": b.language,
                "route": b.route,
                "status": "needs_manual_review",
                "has_diff": False,
                "non_retryable": True,
                "error": msg,
                "attempts": attempts,
            }

        batch_by_file = {b.file_path: b for b in llm_batches}
        if max_workers > 1 and provider != "dry-run" and len(llm_batches) > 1:
            with ThreadPoolExecutor(max_workers=max_workers) as ex:
                futs = {
                    ex.submit(
                        _run_batch_entry,
                        b,
                        sandbox,
                        provider=provider,
                        max_retries=max_retries,
                        run_security_verify=run_security_verify,
                        timeout=timeout,
                        project_map=project_map,
                        app_context=app_context,
                    ): b.file_path
                    for b in llm_batches
                }
                for fut in as_completed(futs):
                    fp = futs[fut]
                    try:
                        results.append(fut.result())
                    except NonRetryableLLMError as exc:
                        aborted_error = str(exc)
                        results.append(_make_abort_entry(batch_by_file[fp], aborted_error, attempts=1))
                        for other_fut in futs:
                            if not other_fut.done():
                                other_fut.cancel()
                        break
            if aborted_error:
                seen_fps = {r["file_path"] for r in results}
                for b in llm_batches:
                    if b.file_path not in seen_fps:
                        results.append(
                            _make_abort_entry(
                                b,
                                f"Aborted after non-retryable LLM error: {aborted_error}",
                                attempts=0,
                            )
                        )
            results.sort(key=lambda x: x["file_path"])
        else:
            for idx_b, b in enumerate(llm_batches):
                try:
                    results.append(
                        _run_batch_entry(
                            b,
                            sandbox,
                            provider=provider,
                            max_retries=max_retries,
                            run_security_verify=run_security_verify,
                            timeout=timeout,
                            project_map=project_map,
                            app_context=app_context,
                        )
                    )
                except NonRetryableLLMError as exc:
                    aborted_error = str(exc)
                    results.append(_make_abort_entry(b, aborted_error, attempts=1))
                    for rem_b in llm_batches[idx_b + 1 :]:
                        results.append(
                            _make_abort_entry(
                                rem_b,
                                f"Aborted after non-retryable LLM error: {aborted_error}",
                                attempts=0,
                            )
                        )
                    break

        if use_escalation and not aborted_error:
            res_idx_by_file = {r["file_path"]: idx_r for idx_r, r in enumerate(results)}
            esc_batches = [
                b for b in llm_batches
                if b.file_path in res_idx_by_file
                and results[res_idx_by_file[b.file_path]].get("status") not in (ready_statuses | {"already_fixed", "skipped"})
                and not results[res_idx_by_file[b.file_path]].get("non_retryable")
            ]
            if esc_batches:
                esc_timeout = max(int(timeout), 300)
                print(
                    f"[escalate] primary={primary_ollama_model} -> secondary={eff_esc_model} "
                    f"ctx={eff_esc_ctx} files={len(esc_batches)}",
                    file=sys.stderr,
                    flush=True,
                )
                with override_ollama_config(model=eff_esc_model, num_ctx=eff_esc_ctx, timeout_sec=esc_timeout):
                    for b in esc_batches:
                        prev_res = results[res_idx_by_file[b.file_path]]
                        sf_esc = sandbox.resolve_sandbox_path(b.file_path)
                        if b.file_path in orig_bytes_by_file:
                            sf_esc.write_bytes(orig_bytes_by_file[b.file_path])
                        sandbox.candidate_texts.pop(b.file_path, None)
                        if isinstance(getattr(sandbox, "diffs", None), dict):
                            sandbox.diffs.pop(b.file_path, None)
                        try:
                            esc_res = _run_batch_entry(
                                b,
                                sandbox,
                                provider=provider,
                                max_retries=max_retries,
                                run_security_verify=run_security_verify,
                                timeout=esc_timeout,
                                project_map=project_map,
                                app_context=app_context,
                            )
                        except NonRetryableLLMError as exc:
                            aborted_error = str(exc)
                            esc_res = _make_abort_entry(b, aborted_error, attempts=1)
                            esc_res["escalated_from"] = primary_ollama_model
                            esc_res["escalated_to"] = eff_esc_model
                            esc_res["primary_status"] = prev_res.get("status")
                            results[res_idx_by_file[b.file_path]] = esc_res
                            break
                        esc_res["escalated_from"] = primary_ollama_model
                        esc_res["escalated_to"] = eff_esc_model
                        esc_res["primary_status"] = prev_res.get("status")
                        if esc_res.get("status") in ready_statuses and esc_res.get("has_diff"):
                            results[res_idx_by_file[b.file_path]] = esc_res
                        else:
                            if b.file_path in orig_bytes_by_file:
                                sf_esc.write_bytes(orig_bytes_by_file[b.file_path])
                            sandbox.candidate_texts.pop(b.file_path, None)
                            if isinstance(getattr(sandbox, "diffs", None), dict):
                                sandbox.diffs.pop(b.file_path, None)
                            esc_res["primary_error"] = prev_res.get("error")
                            results[res_idx_by_file[b.file_path]] = esc_res

        results.sort(key=lambda x: x["file_path"])
        patch_text = sandbox.build_combined_patch()
        ready_files = [r["file_path"] for r in results if r["status"] in ready_statuses and r.get("has_diff")]
        already_fixed_files = [r["file_path"] for r in results if r["status"] == "already_fixed"]

        report: dict[str, Any] = {
            "provider": provider,
            **({"aborted_error": aborted_error} if aborted_error else {}),
            "repo_root": str(repo_root.resolve()),
            "counts": {
                "total_findings": len(findings),
                "auto_fix_findings": len(buckets["auto_fix"]),
                "dependency_policy_findings": len(buckets["dependency_policy"]),
                "manual_only_findings": len(buckets["manual_only"]),
                "skipped_findings": len(buckets["skip"]),
                "file_batches": len(batches),
                "unreadable_files": len(unreadable),
                "ready_to_apply_files": len(ready_files),
                "deterministic_files": sum(1 for r in results if r.get("provider_used") == "deterministic"),
                "already_fixed_files": len(already_fixed_files),
                "deterministic_candidate_files": det_candidate_files,
                "deterministic_fixed_files": det_fixed_files,
                "deterministic_fixed_findings": det_fixed_findings,
            },
            "manual_only_items": [
                {
                    "reason": it["reason"],
                    "file_path": it["file_path"],
                    "rule_id": it["finding"].get("rule_id"),
                    "source_tool": it["finding"].get("source_tool"),
                    "location": it["finding"].get("location"),
                }
                for it in buckets["manual_only"]
            ],
            "skipped_items": [
                {
                    "reason": it["reason"],
                    "rule_id": it["finding"].get("rule_id"),
                    "location": it["finding"].get("location"),
                }
                for it in buckets["skip"]
            ],
            "unreadable_files": unreadable,
            "file_results": results,
            "applied_files": applied_files,
            "backup_dir": backup_dir_str,
        }

        if output_dir is not None:
            report["artifacts"] = export_artifacts(
                output_dir,
                patch_text=patch_text,
                report=report,
            )

        if apply_changes and provider != "dry-run" and ready_files:
            proceed = auto_yes
            if not proceed:
                print(f"\nReady to apply patches to {len(ready_files)} file(s):")
                for rf in ready_files:
                    print(f"  - {rf}")
                ans = input("Apply all listed patches with automatic backup? [y/N]: ").strip().lower()
                proceed = ans in {"y", "yes"}
            if proceed:
                b_dir = sandbox.apply_to_original(ready_files)
                backup_dir_str = str(b_dir)
                applied_files = list(ready_files)
                report["applied_files"] = applied_files
                report["backup_dir"] = backup_dir_str
                if output_dir is not None:
                    report["artifacts"] = export_artifacts(
                        output_dir,
                        patch_text=patch_text,
                        report=report,
                    )

        if feedback_enabled() and provider != "dry-run":
            fb_path = feedback_jsonl_path(output_dir)
            if fb_path is not None:
                try:
                    fb_records = build_feedback_records(
                        report=report,
                        patch_text=patch_text,
                        findings_by_file=findings_by_file,
                        project_map=project_map,
                        provider=provider,
                    )
                    if fb_records:
                        append_jsonl(fb_path, fb_records)
                        report["feedback_file"] = str(fb_path)
                except Exception as fb_exc:
                    print(f"[feedback] warn: failed to write {fb_path}: {fb_exc}")

        return report
    finally:
        if not keep_sandbox:
            sandbox.cleanup()


def _load_input_summary(path: Path) -> tuple[list[dict[str, Any]], dict[str, Any], list[dict[str, Any]]]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if isinstance(data, list):
        return data, {}, []
    if isinstance(data, dict):
        return (
            list(data.get("findings") or []),
            dict(data.get("app_context") or {}),
            list(data.get("coverage_warnings") or []),
        )
    raise ValueError("Summary JSON must be a dict (summary.json) or a list of findings.")


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except Exception:
        pass

    _load_dotenv_if_present(Path(".env"))

    parser = argparse.ArgumentParser(description="IronGuard universal batch auto-remediation runner")
    parser.add_argument("--rollback", type=Path, help="Restore files from an .ironguard_backups/<timestamp> folder")
    parser.add_argument("--repo", type=Path, help="Path to target source repository")
    parser.add_argument("--summary", type=Path, help="Path to summary.json or findings JSON list")
    parser.add_argument("--provider", default="dry-run", choices=["dry-run", "openrouter", "gemini", "ollama"])
    parser.add_argument("--output", type=Path, default=Path("./remediator_out"))
    parser.add_argument("--max-retries", type=int, default=2)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--no-deps", action="store_true", help="Exclude dependency_policy manifests")
    parser.add_argument("--no-security-verify", action="store_true", help="Skip Semgrep/Bandit re-scan")
    parser.add_argument("--apply", action="store_true", help="Apply verified patches to repo after confirmation")
    parser.add_argument("--yes", action="store_true", help="Skip interactive confirmation when --apply is set")
    parser.add_argument("--project-map", type=Path, help="Path to project_map.json generated by worker/project_map.py")
    parser.add_argument("--only-file", action="append", help="Limit run to specific relative file path(s)")
    parser.add_argument("--max-batches", type=int, help="Limit maximum number of file batches to process")
    parser.add_argument("--keep-sandbox", action="store_true", help="Keep temporary sandbox folder for debugging")
    parser.add_argument("--escalate-ollama-model", default=None, help="Optional secondary Ollama model for failed batches (e.g., qwen2.5-coder:14b)")
    parser.add_argument("--escalate-ollama-ctx", type=int, default=None, help="Optional num_ctx override for escalated Ollama model")
    args = parser.parse_args(argv)

    if args.rollback:
        restored = rollback_from_backup(args.rollback)
        print(json.dumps({"rolled_back": restored}, ensure_ascii=False, indent=2))
        return 0

    if not args.repo or not args.summary:
        parser.error("--repo and --summary are required unless --rollback is used.")

    findings, app_ctx, warnings = _load_input_summary(args.summary)
    loaded_project_map = None
    _pm_path = args.project_map
    if _pm_path is None and args.summary is not None:
        _auto_pm = args.summary.parent / "project_map.json"
        if _auto_pm.is_file():
            _pm_path = _auto_pm
    if _pm_path is not None:
        if not _pm_path.is_file():
            raise SystemExit(f"Project map file not found: {_pm_path}")
        loaded_project_map = json.loads(_pm_path.read_text(encoding="utf-8"))
        print(f"[info] Loaded project_map: {_pm_path}", file=_ig_sys.stderr)

    report = run_batch_remediation(
        repo_root=args.repo,
        findings=findings,
        app_context=app_ctx,
        coverage_warnings=warnings,
        provider=args.provider,
        output_dir=args.output,
        max_retries=args.max_retries,
        max_workers=args.workers,
        include_dependencies=not args.no_deps,
        run_security_verify=not args.no_security_verify,
        apply_changes=args.apply,
        auto_yes=args.yes,
        keep_sandbox=args.keep_sandbox,
        timeout=args.timeout,
        only_files=args.only_file,
        max_batches=args.max_batches,
        project_map=loaded_project_map,
        escalate_ollama_model=args.escalate_ollama_model,
        escalate_ollama_ctx=args.escalate_ollama_ctx,
    )
    print(json.dumps(report["counts"], ensure_ascii=False, indent=2))
    if report.get("file_results"):
        print("File results:")
        for fr in report["file_results"]:
            parts = [f"attempts={fr.get('attempts', 0)}"]
            if fr.get("syntax_tool"):
                parts.append(f"syntax={fr['syntax_tool']}")
            if fr.get("security_tool"):
                parts.append(f"sec={fr['security_tool']}")
            if fr.get("findings_before") is not None or fr.get("findings_after") is not None:
                parts.append(f"findings={fr.get('findings_before')}->{fr.get('findings_after')}")
            if fr.get("skipped_fingerprints"):
                parts.append(f"skipped={len(fr['skipped_fingerprints'])}")
            if fr.get("review_warnings"):
                parts.append(f"warnings={len(fr['review_warnings'])}")
            if isinstance(fr.get("critic"), dict) and fr["critic"].get("verdict"):
                parts.append(f"critic={fr['critic']['verdict']}")
            extra = f" | err={str(fr['error']).splitlines()[0][:120]}" if fr.get("error") else ""
            print(f"  - {fr['file_path']} ({fr['language']}): {fr['status']} [{', '.join(parts)}]{extra}")
    if report.get("artifacts"):
        print("Artifacts:", report["artifacts"])
    if report.get("backup_dir"):
        print("Backup:", report["backup_dir"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
