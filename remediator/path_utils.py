"""Shared path and text hygiene helpers for IronGuard remediator."""
from __future__ import annotations

from pathlib import Path


def normalize_rel_path(path_value: str | None) -> str:
    """Normalize slashes and leading './' or '/' without stripping dotfiles like .env."""
    text = (path_value or "").strip().replace("\\", "/")
    while text.startswith("./") or text.startswith("/"):
        text = text[2:] if text.startswith("./") else text[1:]
    parts = [part for part in text.split("/") if part and part != "."]
    return "/".join(parts)


def strip_nul(text: str) -> str:
    """Strip NUL bytes before writing strings to PostgreSQL jsonb or diffs."""
    return text.replace("\x00", "")


def read_text_utf8_safe(path: Path) -> str:
    """Read UTF-8 text consistently with replacement fallback."""
    return path.read_bytes().decode("utf-8", errors="replace")
