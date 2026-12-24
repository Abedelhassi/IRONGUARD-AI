from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field

AppType = Literal["auto", "web", "api", "mobile", "desktop", "cli", "infra", "library", "fullstack"]
ScanProfile = Literal["auto", "full", "static_only", "dast_only", "dast_deep"]


class ProjectAppContextInput(BaseModel):
    uses_external_cdn: bool = False
    uses_microphone: bool = False
    uses_websockets: bool = False
    notes: str | None = Field(default=None, max_length=500)


class ProjectCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    app_type: AppType = "auto"
    target_url: str | None = Field(default=None, max_length=500)
    repo_local_path: str | None = Field(default=None, max_length=500)
    app_context: ProjectAppContextInput = Field(default_factory=ProjectAppContextInput)


class ProjectVerifyResponse(BaseModel):
    project_id: UUID
    is_verified: bool
    method: str
    detail: str


class ScanCreate(BaseModel):
    project_id: UUID
    profile: ScanProfile = "auto"


class ScanCreatedResponse(BaseModel):
    scan_id: UUID
    status: str
    profile: str
    created_at: datetime


class ProtectionLayer(BaseModel):
    target_type: Literal["web", "api", "mobile", "desktop", "cli", "infra", "library", "fullstack"]
    layer_name_ar: str
    immediate_shield_ar: str
    config_or_rule_snippet: str | None = None
    code_fix_strategy_ar: str
    verification_check_ar: str


class FindingAnalysis(BaseModel):
    fingerprint: str
    title_ar: str
    risk_summary_ar: str
    likely_false_positive_reason_ar: str | None = None
    manual_fix_steps_ar: list[str]
    caution_note_ar: str | None = None
    lesson_slug: str | None = None
    protection_layer: ProtectionLayer


class ArabicScanReport(BaseModel):
    executive_summary_ar: str
    coverage_notice_ar: str | None = None
    overall_protection_strategy_ar: str
    priority_order: list[str]
    top_findings: list[FindingAnalysis]
    confidence: Literal["high", "medium", "low"]


class FindingBatchReport(BaseModel):
    findings: list[FindingAnalysis]


class SummaryOnlyReport(BaseModel):
    executive_summary_ar: str
    coverage_notice_ar: str | None = None
    overall_protection_strategy_ar: str
    priority_order: list[str]
    confidence: Literal["high", "medium", "low"]


class AnalyzeResponse(BaseModel):
    scan_id: UUID
    ai_report: dict[str, Any]
    findings_updated: int


class AnalyzeBatchRequest(BaseModel):
    scan_id: UUID
    fingerprints: list[str] = Field(min_length=1, max_length=10)


class AnalyzeBatchResponse(BaseModel):
    scan_id: UUID
    analyzed: int
    total_analyzed: int
    failed: int = 0


class AnalyzeFinalizeRequest(BaseModel):
    scan_id: UUID
    force_missing: bool = True


from datetime import datetime as _dt
from typing import Literal as _Literal
from uuid import UUID as _UUID

from pydantic import BaseModel as _BaseModel
from pydantic import Field as _Field


class RemediationCreate(_BaseModel):
    provider: _Literal["openrouter", "gemini", "ollama", "dry-run"] | None = None
    only_files: list[str] = _Field(default_factory=list, max_length=50)
    max_retries: int = _Field(default=2, ge=0, le=5)
    max_batches: int | None = _Field(default=None, ge=1, le=50)
    include_dependencies: bool = True


class RemediationCreatedResponse(_BaseModel):
    remediation_id: _UUID
    scan_id: _UUID
    status: str
    provider: str
    created_at: _dt
