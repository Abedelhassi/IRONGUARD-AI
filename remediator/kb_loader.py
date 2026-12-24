"""Lightweight stdlib-only loader for remediation knowledge cards in content/kb/*.md."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_KB_DIR = Path(__file__).resolve().parent.parent / "content" / "kb"


@dataclass(frozen=True)
class KBCard:
    card_id: str
    title: str
    rules: tuple[str, ...]
    tags: tuple[str, ...]
    sections: dict[str, str] = field(default_factory=dict)
    path: Path | None = None

    def for_mode(self, mode: str) -> str:
        return self.sections.get(mode.strip().lower(), "")


def _parse_frontmatter(text: str) -> tuple[dict[str, Any], str]:
    if not text.startswith("---\n"):
        return {}, text
    end = text.find("\n---\n", 4)
    if end == -1:
        return {}, text
    meta_raw = text[4:end]
    body = text[end + 5 :]
    meta: dict[str, Any] = {}
    for raw_line in meta_raw.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, val = line.split(":", 1)
        key = key.strip()
        val = val.strip()
        if val.startswith("[") and val.endswith("]"):
            items = [
                item.strip().strip('"').strip("'")
                for item in val[1:-1].split(",")
                if item.strip().strip('"').strip("'")
            ]
            meta[key] = items
        else:
            meta[key] = val.strip('"').strip("'")
    return meta, body


def _parse_sections(body: str) -> dict[str, str]:
    sections: dict[str, str] = {}
    current: str | None = None
    buf: list[str] = []
    for line in body.splitlines():
        if line.startswith("## "):
            if current is not None:
                sections[current] = "\n".join(buf).strip()
            current = line[3:].strip().lower()
            buf = []
        elif current is not None:
            buf.append(line)
    if current is not None:
        sections[current] = "\n".join(buf).strip()
    return sections


def _as_tuple(val: Any) -> tuple[str, ...]:
    if isinstance(val, list):
        return tuple(str(x).strip() for x in val if str(x).strip())
    if isinstance(val, str) and val.strip():
        return (val.strip(),)
    return ()


def load_kb_cards(kb_dir: Path | None = None) -> dict[str, KBCard]:
    target_dir = kb_dir if kb_dir is not None else DEFAULT_KB_DIR
    if not target_dir.is_dir():
        return {}
    loaded: dict[str, KBCard] = {}
    for path in sorted(target_dir.glob("*.md")):
        raw = path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
        meta, body = _parse_frontmatter(raw)
        card_id = str(meta.get("id") or path.stem).strip()
        if not card_id:
            continue
        title = str(meta.get("title") or card_id).strip()
        sections = _parse_sections(body)
        loaded[card_id] = KBCard(
            card_id=card_id,
            title=title,
            rules=_as_tuple(meta.get("rules")),
            tags=_as_tuple(meta.get("tags")),
            sections=sections,
            path=path,
        )
    return loaded


def render_mode_rule(card_id: str, mode: str, fallback: str = "", kb_dir: Path | None = None) -> str:
    card = load_kb_cards(kb_dir).get(card_id)
    if card is not None:
        text = card.for_mode(mode)
        if text:
            return text
    return fallback


def select_cards_for_rules(rule_ids: Iterable[str], kb_dir: Path | None = None) -> list[KBCard]:
    needles = [str(r).strip().lower() for r in rule_ids if str(r).strip()]
    if not needles:
        return []
    matched: list[KBCard] = []
    for card in load_kb_cards(kb_dir).values():
        keys = [k.strip().lower() for k in card.rules if k.strip()]
        if any((k == n) or (len(k) >= 3 and k in n) for k in keys for n in needles):
            matched.append(card)
    return matched
