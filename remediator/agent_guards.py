from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ToolOutcome:
    ok: bool
    tool: str
    output: str
    data: dict[str, Any] = field(default_factory=dict)
    error: str = ""
    elapsed_ms: int = 0


@dataclass
class AgentEvent:
    step: int
    phase: str
    kind: str  # tool | transition | hook_block | stuck | system | finish | abort
    tool: str | None
    args_summary: str
    ok: bool
    detail: str
    elapsed_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "step": self.step,
            "phase": self.phase,
            "kind": self.kind,
            "tool": self.tool,
            "args_summary": self.args_summary,
            "ok": self.ok,
            "detail": self.detail,
            "elapsed_ms": self.elapsed_ms,
        }


def _sha_short(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:12]


class StuckDetector:
    """Detects repeated calls, A-B-A-B oscillations, and repeated error loops."""

    def __init__(
        self,
        *,
        max_same_call: int = 2,
        max_same_failed_call: int = 2,
        max_same_error: int = 3,
        max_interventions: int = 2,
    ) -> None:
        self.max_same_call = max_same_call
        self.max_same_failed_call = max_same_failed_call
        self.max_same_error = max_same_error
        self.max_interventions = max_interventions
        self.call_sigs: list[str] = []
        self.call_counts: dict[str, int] = {}
        self.failed_call_counts: dict[str, int] = {}
        self.error_counts: dict[str, int] = {}
        self.interventions: int = 0
        self.sig_tools: dict[str, str] = {}

    def _sig(self, tool: str, args: dict[str, Any]) -> str:
        canon = json.dumps({"t": tool, "a": args}, sort_keys=True, ensure_ascii=True, default=str)
        return _sha_short(canon)

    def check_before(self, tool: str, args: dict[str, Any]) -> str | None:
        sig = self._sig(tool, args)
        if self.call_counts.get(sig, 0) >= self.max_same_call:
            return f"Repeated identical call to {tool} {self.call_counts[sig]} times."
        if self.failed_call_counts.get(sig, 0) >= self.max_same_failed_call:
            return f"Repeated failing call to {tool} with identical arguments."
        return None

    def record_after(self, tool: str, args: dict[str, Any], outcome: ToolOutcome) -> str | None:
        sig = self._sig(tool, args)
        self.call_sigs.append(sig)
        self.sig_tools[sig] = tool
        self.call_counts[sig] = self.call_counts.get(sig, 0) + 1
        if not outcome.ok:
            self.failed_call_counts[sig] = self.failed_call_counts.get(sig, 0) + 1
            err_key = _sha_short(f"{tool}:{outcome.error[:240]}")
            self.error_counts[err_key] = self.error_counts.get(err_key, 0) + 1
            if self.error_counts[err_key] >= self.max_same_error:
                return f"Same error repeated {self.error_counts[err_key]} times on {tool}."
        if len(self.call_sigs) >= 6:
            tail = self.call_sigs[-6:]
            if tail[0] == tail[2] == tail[4] and tail[1] == tail[3] == tail[5] and tail[0] != tail[1]:
                return "Oscillation loop detected (alternating A/B tool calls)."
        return None

    def register_intervention(self, reason: str) -> tuple[bool, str]:
        self.interventions += 1
        should_abort = self.interventions > self.max_interventions
        msg = (
            f"STUCK_DETECTED ({self.interventions}/{self.max_interventions}): {reason} "
            "Change strategy, skip an unfixable finding with skip_finding, or inspect different context."
        )
        return should_abort, msg

    def reset_tool(self, tool: str) -> None:
        drop = [s for s, t in self.sig_tools.items() if t == tool]
        for s in drop:
            self.call_counts.pop(s, None)
            self.failed_call_counts.pop(s, None)
            self.sig_tools.pop(s, None)


class Condenser:
    """Maintains a bounded-size history view while the full event_log remains intact."""

    def __init__(self, *, keep_recent: int = 4, max_summary_chars: int = 1600, max_item_chars: int = 900) -> None:
        self.keep_recent = max(1, keep_recent)
        self.max_summary_chars = max(300, max_summary_chars)
        self.max_item_chars = max(200, max_item_chars)
        self._turns: list[dict[str, Any]] = []
        self._archived: list[str] = []

    def add_turn(self, *, step: int, phase: str, label: str, ok: bool, detail: str) -> None:
        clean_detail = detail.strip()
        if len(clean_detail) > self.max_item_chars:
            clean_detail = clean_detail[: self.max_item_chars] + "\n...[truncated]"
        self._turns.append(
            {
                "step": step,
                "phase": phase,
                "label": label,
                "ok": ok,
                "detail": clean_detail,
            }
        )
        while len(self._turns) > self.keep_recent:
            old = self._turns.pop(0)
            one_line = " ".join(old["detail"].splitlines())[:160]
            status = "OK" if old["ok"] else "ERR"
            self._archived.append(f"- S{old['step']} [{old['phase']}/{status}] {old['label']}: {one_line}")
        # Trim oldest archived lines if over budget
        while sum(len(x) + 1 for x in self._archived) > self.max_summary_chars and len(self._archived) > 1:
            self._archived.pop(0)

    def render(self, *, plan_summary: str, phase: str) -> str:
        parts: list[str] = [f"CURRENT_PHASE={phase}"]
        if phase == "PLAN":
            parts.append("ALLOWED_NOW=list_files,read_file,grep_search,skip_finding,decision=enter_act")
        else:
            parts.append("ALLOWED_NOW=list_files,read_file,grep_search,edit_file,skip_finding,verify_sandbox,decision=finish|abort")
        if plan_summary:
            parts.append(f"ACTIVE_PLAN: {plan_summary}")
        if self._archived:
            parts.append("CONDENSED_HISTORY:\n" + "\n".join(self._archived))
        if self._turns:
            recent_lines: list[str] = []
            for t in self._turns:
                status = "OK" if t["ok"] else "ERR"
                recent_lines.append(f"[S{t['step']} {t['phase']} {status}] {t['label']}\n{t['detail']}")
            parts.append("RECENT_TURNS:\n" + "\n---\n".join(recent_lines))
        return "\n\n".join(parts)
