from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

CONFIG_HINT_FILES: tuple[str, ...] = (
    "tsconfig.json",
    "pyproject.toml",
    "Cargo.toml",
    "go.mod",
    "package.json",
    ".npmrc",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".ig_tmp_", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp_path), str(target))
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


class SandboxWorkspace:
    def __init__(self, repo_root: Path, sandbox_root: Path | None = None) -> None:
        self.repo_root = repo_root.resolve()
        self._owns_root = sandbox_root is None
        self.root = (
            Path(tempfile.mkdtemp(prefix="ironguard_sandbox_")).resolve()
            if sandbox_root is None
            else sandbox_root.resolve()
        )
        self.root.mkdir(parents=True, exist_ok=True)
        self.original_sha256: dict[str, str] = {}
        self.staged_files: set[str] = set()
        self.diffs: dict[str, str] = {}
        self.candidate_texts: dict[str, str] = {}

    def resolve_sandbox_path(self, rel_path: str) -> Path:
        target = (self.root / rel_path).resolve()
        target.relative_to(self.root)
        return target

    def resolve_repo_path(self, rel_path: str) -> Path:
        target = (self.repo_root / rel_path).resolve()
        target.relative_to(self.repo_root)
        return target

    def stage_files(self, rel_paths: list[str], *, copy_configs: bool = True) -> None:
        to_copy = set(rel_paths)
        if copy_configs:
            for cfg in CONFIG_HINT_FILES:
                if (self.repo_root / cfg).is_file():
                    to_copy.add(cfg)
            for csproj in self.repo_root.glob("*.csproj"):
                to_copy.add(csproj.name)

        for rel in sorted(to_copy):
            src = self.resolve_repo_path(rel)
            if not src.is_file():
                continue
            dst = self.resolve_sandbox_path(rel)
            dst.parent.mkdir(parents=True, exist_ok=True)
            data = src.read_bytes()
            dst.write_bytes(data)
            self.original_sha256[rel] = sha256_bytes(data)
            self.staged_files.add(rel)

    def write_candidate(self, rel_path: str, content: str) -> Path:
        dst = self.resolve_sandbox_path(rel_path)
        data = content.encode("utf-8")
        _atomic_write_bytes(dst, data)
        self.candidate_texts[rel_path] = content
        return dst

    def record_diff(self, rel_path: str, diff_text: str) -> None:
        if diff_text:
            self.diffs[rel_path] = diff_text

    def build_combined_patch(self) -> str:
        parts = [self.diffs[k] for k in sorted(self.diffs.keys()) if self.diffs[k]]
        return "".join(p if p.endswith("\n") else p + "\n" for p in parts)

    def apply_to_original(
        self,
        approved_rel_paths: list[str],
        *,
        backup_root: Path | None = None,
    ) -> Path:
        # 1) Pre-flight SHA-256 verification before modifying a single byte
        for rel in approved_rel_paths:
            if rel not in self.candidate_texts:
                raise ValueError(f"No candidate patch prepared for {rel}")
            repo_file = self.resolve_repo_path(rel)
            expected_sha = self.original_sha256.get(rel)
            if not repo_file.is_file():
                raise FileNotFoundError(f"Target file disappeared: {rel}")
            actual_sha = sha256_file(repo_file)
            if expected_sha and actual_sha != expected_sha:
                raise RuntimeError(
                    f"Refusing to overwrite {rel}: file changed since scan/staging (SHA-256 mismatch)."
                )

        stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
        b_base = backup_root.resolve() if backup_root else (self.repo_root / ".ironguard_backups")
        backup_dir = b_base / stamp
        backup_dir.mkdir(parents=True, exist_ok=True)

        manifest: dict[str, Any] = {
            "created_at": datetime.now(UTC).isoformat(),
            "repo_root": str(self.repo_root),
            "files": [],
        }

        # 2) Backup every approved file first
        for rel in approved_rel_paths:
            repo_file = self.resolve_repo_path(rel)
            b_file = backup_dir / rel
            b_file.parent.mkdir(parents=True, exist_ok=True)
            raw = repo_file.read_bytes()
            b_file.write_bytes(raw)
            manifest["files"].append(
                {
                    "rel_path": rel,
                    "original_sha256": sha256_bytes(raw),
                    "backup_file": rel,
                }
            )
        (backup_dir / "manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

        # 3) Atomically write all approved files
        for rel in approved_rel_paths:
            repo_file = self.resolve_repo_path(rel)
            _atomic_write_bytes(repo_file, self.candidate_texts[rel].encode("utf-8"))

        return backup_dir

    def cleanup(self) -> None:
        if self._owns_root and self.root.exists():
            shutil.rmtree(self.root, ignore_errors=True)


def rollback_from_backup(backup_dir: Path) -> list[str]:
    b_dir = backup_dir.resolve()
    manifest_path = b_dir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"manifest.json not found in {b_dir}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    repo_root = Path(manifest["repo_root"]).resolve()
    restored: list[str] = []
    for entry in manifest.get("files") or []:
        rel = str(entry["rel_path"])
        src = (b_dir / str(entry["backup_file"])).resolve()
        src.relative_to(b_dir)
        dst = (repo_root / rel).resolve()
        dst.relative_to(repo_root)
        _atomic_write_bytes(dst, src.read_bytes())
        restored.append(rel)
    return restored


def export_artifacts(
    output_dir: Path,
    *,
    patch_text: str,
    report: dict[str, Any],
) -> dict[str, str]:
    out = output_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)
    patch_path = out / "batch_fix.patch"
    report_path = out / "remediation_report.json"
    patch_path.write_bytes(patch_text.encode("utf-8"))
    report_path.write_bytes(json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8"))
    return {
        "patch_file": str(patch_path),
        "report_file": str(report_path),
    }
