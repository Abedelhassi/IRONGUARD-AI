"""Configuration dataclass synced from run_batch_remediation (all parameters)."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass
class RemediationConfig:
    repo_root: Path
    findings: list[dict[str, Any]]
    app_context: dict[str, Any] | None = None
    coverage_warnings: list[dict[str, Any]] | None = None
    provider: str = 'dry-run'
    output_dir: Path | None = None
    max_retries: int = 2
    max_workers: int = 1
    include_dependencies: bool = True
    run_security_verify: bool = True
    apply_changes: bool = False
    auto_yes: bool = False
    keep_sandbox: bool = False
    timeout: int = 120
    only_files: list[str] | None = None
    max_batches: int | None = None
    project_map: dict | None = None
    escalate_ollama_model: str | None = None
    escalate_ollama_ctx: int | None = None
