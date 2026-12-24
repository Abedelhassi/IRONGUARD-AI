from __future__ import annotations

import ipaddress
import json
import os
import secrets
import socket
from urllib.parse import urljoin, urlparse
from uuid import UUID

import dns.resolver
import httpx
from fastapi import APIRouter, HTTPException, status
from schemas import ProjectCreate, ProjectVerifyResponse

from db import get_conn

router = APIRouter()

METADATA_IPS = {"169.254.169.254", "fd00:ec2::254"}
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


def _allow_private() -> bool:
    return os.getenv("ALLOW_PRIVATE_TARGETS", "false").lower() == "true"


def inspect_target_url(url: str) -> tuple[bool, bool, str | None]:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False, False, "target_url must start with http:// or https://"
    host = parsed.hostname.lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    if host in {"localhost", "host.docker.internal"}:
        return True, True, None

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return False, False, f"DNS resolution failed: {exc}"

    is_private = False
    for info in infos:
        ip_str = info[4][0]
        if ip_str in METADATA_IPS:
            return False, True, "Metadata IP addresses are blocked."
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        is_cgnat = isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in CGNAT_NET
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or is_cgnat:
            is_private = True
        if ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified:
            is_private = True

    return True, is_private, None


@router.get("")
def list_projects() -> list[dict]:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT p.id, p.name, p.app_type, p.target_url, p.repo_local_path,
                       p.is_verified, p.app_context, p.created_at, p.updated_at,
                       ls.id AS last_scan_id,
                       ls.status AS last_scan_status,
                       ls.security_score AS last_security_score,
                       ls.created_at AS last_scan_at
                FROM projects p
                LEFT JOIN LATERAL (
                    SELECT id, status, security_score, created_at
                    FROM scans s
                    WHERE s.project_id = p.id
                    ORDER BY s.created_at DESC
                    LIMIT 1
                ) ls ON TRUE
                ORDER BY p.created_at DESC
                """
            )
            return cur.fetchall()


@router.post("", status_code=status.HTTP_201_CREATED)
def create_project(payload: ProjectCreate) -> dict:
    target_url = (payload.target_url or "").strip() or None
    repo_local_path = (payload.repo_local_path or "").strip() or None

    if not target_url and not repo_local_path:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide at least target_url or repo_local_path.",
        )
    if target_url:
        parsed = urlparse(target_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="target_url must be a valid http:// or https:// URL.",
            )

    verify_token = secrets.token_urlsafe(24)
    ctx_json = json.dumps(payload.app_context.model_dump(), ensure_ascii=False)

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO projects (name, app_type, target_url, repo_local_path, verify_token, app_context)
                VALUES (%s, %s, %s, %s, %s, %s::jsonb)
                RETURNING id, name, app_type, target_url, repo_local_path, verify_token, is_verified, app_context, created_at
                """,
                (payload.name.strip(), payload.app_type, target_url, repo_local_path, verify_token, ctx_json),
            )
            row = cur.fetchone()
        conn.commit()
    return row


@router.get("/{project_id}")
def get_project(project_id: UUID) -> dict:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, name, app_type, target_url, repo_local_path, verify_token,
                       is_verified, verified_at, app_context, created_at, updated_at
                FROM projects
                WHERE id = %s
                """,
                (project_id,),
            )
            row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")
    return row


@router.post("/{project_id}/verify", response_model=ProjectVerifyResponse)
def verify_project(project_id: UUID) -> ProjectVerifyResponse:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, target_url, repo_local_path, verify_token, is_verified FROM projects WHERE id = %s",
                (project_id,),
            )
            project = cur.fetchone()
        if not project:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")

        if project["is_verified"]:
            return ProjectVerifyResponse(
                project_id=project_id,
                is_verified=True,
                method="already_verified",
                detail="Project is already verified.",
            )

        target_url: str | None = project["target_url"]
        token: str = project["verify_token"]
        allow_priv = _allow_private()

        if not target_url:
            with conn.cursor() as cur:
                cur.execute("UPDATE projects SET is_verified = TRUE, verified_at = now(), updated_at = now() WHERE id = %s", (project_id,))
            conn.commit()
            return ProjectVerifyResponse(
                project_id=project_id,
                is_verified=True,
                method="local_repo",
                detail="Static-only local repository marked verified.",
            )

        ok, is_private, err = inspect_target_url(target_url)
        if not ok:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=err or "Invalid target_url.")

        if is_private:
            if not allow_priv:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Private/local target URLs are disabled (ALLOW_PRIVATE_TARGETS=false).",
                )
            with conn.cursor() as cur:
                cur.execute("UPDATE projects SET is_verified = TRUE, verified_at = now(), updated_at = now() WHERE id = %s", (project_id,))
            conn.commit()
            return ProjectVerifyResponse(
                project_id=project_id,
                is_verified=True,
                method="local_dev_bypass",
                detail="Private/local target verified under ALLOW_PRIVATE_TARGETS=true.",
            )

        # 1) فحص ملف /.well-known/ironguard.txt مع حماية SSRF على كل قفزة تحويل
        parsed = urlparse(target_url)
        check_url = f"{parsed.scheme}://{parsed.netloc}/.well-known/ironguard.txt"
        http_verified = False
        for _ in range(3):
            hop_ok, hop_priv, _ = inspect_target_url(check_url)
            if not hop_ok or (hop_priv and not allow_priv):
                break
            try:
                with httpx.Client(timeout=8.0, follow_redirects=False) as client:
                    resp = client.get(check_url, headers={"User-Agent": "IronGuard-Ai-Verifier/2.0"})
            except httpx.HTTPError:
                break
            if resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("location"):
                check_url = urljoin(check_url, resp.headers["location"])
                continue
            if resp.status_code == 200 and token in resp.text:
                http_verified = True
            break

        if http_verified:
            with conn.cursor() as cur:
                cur.execute("UPDATE projects SET is_verified = TRUE, verified_at = now(), updated_at = now() WHERE id = %s", (project_id,))
            conn.commit()
            return ProjectVerifyResponse(
                project_id=project_id,
                is_verified=True,
                method="well_known_file",
                detail="Verified via /.well-known/ironguard.txt",
            )

        # 2) فحص سجل DNS TXT
        host = parsed.hostname or ""
        dns_verified = False
        for record_name in (f"_ironguard.{host}", host):
            try:
                answers = dns.resolver.resolve(record_name, "TXT", lifetime=5.0)
                for rdata in answers:
                    txt = "".join(part.decode("utf-8", errors="ignore") for part in rdata.strings)
                    if token in txt:
                        dns_verified = True
                        break
            except Exception:
                continue
            if dns_verified:
                break

        if dns_verified:
            with conn.cursor() as cur:
                cur.execute("UPDATE projects SET is_verified = TRUE, verified_at = now(), updated_at = now() WHERE id = %s", (project_id,))
            conn.commit()
            return ProjectVerifyResponse(
                project_id=project_id,
                is_verified=True,
                method="dns_txt",
                detail=f"Verified via DNS TXT record on {host}.",
            )

    return ProjectVerifyResponse(
        project_id=project_id,
        is_verified=False,
        method="none",
        detail=f"Token not found. Host token at /.well-known/ironguard.txt or TXT record ironguard-verify={token}",
    )