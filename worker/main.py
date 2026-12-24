from __future__ import annotations

import os
import signal
import socket
import sys
import threading
import time
import uuid

import psycopg
from dotenv import load_dotenv
from pipeline import execute_scan
from psycopg.rows import dict_row
from remediation_runner import (
    claim_next_remediation,
    ensure_remediations_schema,
    execute_remediation,
    recover_stale_remediations,
)

STOP_EVENT = threading.Event()


def _handle_stop(signum: int, _frame: object) -> None:
    print(f"[worker] Received signal {signum}, shutting down gracefully...", flush=True)
    STOP_EVENT.set()


def _recover_stale_scans(conn: psycopg.Connection) -> None:
    with conn.cursor() as cur:
        cur.execute(
            """
            UPDATE scans
            SET status = CASE WHEN attempts < 3 THEN 'queued' ELSE 'failed' END,
                error_message = CASE WHEN attempts < 3 THEN error_message ELSE 'worker_heartbeat_expired' END,
                worker_id = NULL,
                heartbeat_at = NULL
            WHERE status = 'running'
              AND heartbeat_at < now() - interval '15 minutes'
            """
        )
    conn.commit()


def _claim_next_scan(conn: psycopg.Connection, worker_id: str) -> dict | None:
    with conn.cursor() as cur:
        cur.execute(
            """
            WITH next_job AS (
                SELECT id FROM scans
                WHERE status = 'queued'
                ORDER BY created_at ASC
                LIMIT 1
                FOR UPDATE SKIP LOCKED
            )
            UPDATE scans s
            SET status = 'running',
                attempts = s.attempts + 1,
                worker_id = %s,
                started_at = COALESCE(s.started_at, now()),
                heartbeat_at = now()
            FROM next_job
            WHERE s.id = next_job.id
            RETURNING s.id, s.project_id, s.profile, s.attempts
            """,
            (worker_id,),
        )
        row = cur.fetchone()
    conn.commit()
    return row


def _heartbeat_loop(db_url: str, scan_id: str, done_evt: threading.Event) -> None:
    while not done_evt.wait(30.0):
        try:
            with psycopg.connect(db_url, autocommit=True) as hb_conn:
                with hb_conn.cursor() as cur:
                    cur.execute("UPDATE scans SET heartbeat_at = now() WHERE id = %s AND status = 'running'", (scan_id,))
        except Exception as exc:
            print(f"[worker] Heartbeat error for scan {scan_id}: {exc}", flush=True)


def _remediation_heartbeat_loop(db_url: str, rem_id: str, done_evt: threading.Event) -> None:
    while not done_evt.wait(30.0):
        try:
            with psycopg.connect(db_url, autocommit=True) as hb_conn:
                with hb_conn.cursor() as cur:
                    cur.execute(
                        "UPDATE remediations SET heartbeat_at = now() WHERE id = %s AND status = 'running'",
                        (rem_id,),
                    )
        except Exception as exc:
            print(f"[worker] Heartbeat error for remediation {rem_id}: {exc}", flush=True)


def main() -> int:
    load_dotenv()
    db_url = os.getenv("DATABASE_URL")
    if not db_url:
        print("[worker] DATABASE_URL is required.", file=sys.stderr, flush=True)
        return 1

    signal.signal(signal.SIGINT, _handle_stop)
    signal.signal(signal.SIGTERM, _handle_stop)

    worker_id = f"{socket.gethostname()}-{uuid.uuid4().hex[:6]}"
    poll_seconds = float(os.getenv("WORKER_POLL_SECONDS", "3"))
    run_once = "--once" in sys.argv
    schema_ready = False
    print(f"[worker] Started ({worker_id})", flush=True)

    while not STOP_EVENT.is_set():
        try:
            with psycopg.connect(db_url, row_factory=dict_row) as conn:
                if not schema_ready:
                    ensure_remediations_schema(conn)
                    schema_ready = True

                _recover_stale_scans(conn)
                recover_stale_remediations(conn)

                job = _claim_next_scan(conn, worker_id)
                if job:
                    scan_id = str(job["id"])
                    print(f"[worker] Running scan {scan_id} (profile={job['profile']}, attempt={job['attempts']})", flush=True)
                    done_evt = threading.Event()
                    hb = threading.Thread(target=_heartbeat_loop, args=(db_url, scan_id, done_evt), daemon=True)
                    hb.start()
                    try:
                        execute_scan(conn, job)
                        print(f"[worker] Finished scan {scan_id}", flush=True)
                    except Exception as exc:
                        conn.rollback()
                        print(f"[worker] Scan {scan_id} failed: {exc}", file=sys.stderr, flush=True)
                        with conn.cursor() as cur:
                            cur.execute(
                                "UPDATE scans SET status = 'failed', error_message = %s, finished_at = now() WHERE id = %s",
                                (str(exc)[:500], scan_id),
                            )
                        conn.commit()
                    finally:
                        done_evt.set()
                        hb.join(timeout=2.0)

                    if run_once:
                        return 0
                    continue

                rem_job = claim_next_remediation(conn, worker_id)
                if not rem_job:
                    if run_once:
                        print("[worker] No queued scans or remediations.", flush=True)
                        return 0
                    STOP_EVENT.wait(poll_seconds)
                    continue

                rem_id = str(rem_job["id"])
                print(
                    f"[worker] Running remediation {rem_id} (scan={rem_job['scan_id']}, provider={rem_job['provider']}, attempt={rem_job['attempts']})",
                    flush=True,
                )
                done_evt = threading.Event()
                hb = threading.Thread(
                    target=_remediation_heartbeat_loop,
                    args=(db_url, rem_id, done_evt),
                    daemon=True,
                )
                hb.start()
                try:
                    execute_remediation(conn, rem_job)
                    print(f"[worker] Finished remediation {rem_id}", flush=True)
                except Exception as exc:
                    conn.rollback()
                    print(f"[worker] Remediation {rem_id} failed: {exc}", file=sys.stderr, flush=True)
                    with conn.cursor() as cur:
                        cur.execute(
                            """
                            UPDATE remediations
                            SET status = 'failed',
                                error_message = %s,
                                worker_id = NULL,
                                heartbeat_at = NULL,
                                finished_at = now()
                            WHERE id = %s
                            """,
                            (str(exc).replace("\x00", "<NUL>")[:500], rem_id),
                        )
                    conn.commit()
                finally:
                    done_evt.set()
                    hb.join(timeout=2.0)

                if run_once:
                    return 0
        except psycopg.OperationalError as exc:
            print(f"[worker] DB connection error: {exc}. Retrying in 5s...", flush=True)
            STOP_EVENT.wait(5.0)
        except Exception as exc:
            print(f"[worker] Unexpected loop error: {exc}", flush=True)
            time.sleep(3.0)

    print("[worker] Stopped cleanly.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())