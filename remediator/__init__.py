from __future__ import annotations

from typing import TYPE_CHECKING, Any

from .context_slicer import FileBatch, build_file_batches
from .patch_schema import FilePatchProposal, PatchHunk, apply_hunks
from .policy import classify_finding, classify_findings
from .sandbox import SandboxWorkspace, rollback_from_backup
from .verifiers import VerificationResult, verify_file

if TYPE_CHECKING:
    from .batch_runner import run_batch_remediation

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "FileBatch",
    "FilePatchProposal",
    "PatchHunk",
    "SandboxWorkspace",
    "VerificationResult",
    "apply_hunks",
    "build_file_batches",
    "classify_finding",
    "classify_findings",
    "rollback_from_backup",
    "run_batch_remediation",
    "verify_file",
]


def __getattr__(name: str) -> Any:
    if name == "run_batch_remediation":
        from .batch_runner import run_batch_remediation
        return run_batch_remediation
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
