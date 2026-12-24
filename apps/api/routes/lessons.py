from __future__ import annotations

from fastapi import APIRouter, HTTPException, status

from db import get_conn

router = APIRouter()


@router.get("")
def list_lessons() -> list[dict]:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT slug, title_ar, summary_ar, duration_minutes, match_keys, applies_to
                FROM lessons
                ORDER BY slug
                """
            )
            return cur.fetchall()


@router.get("/{slug}")
def get_lesson(slug: str) -> dict:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT slug, title_ar, summary_ar, duration_minutes, match_keys, applies_to, markdown_body, updated_at
                FROM lessons
                WHERE slug = %s
                """,
                (slug,),
            )
            row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Lesson not found.")
    return row