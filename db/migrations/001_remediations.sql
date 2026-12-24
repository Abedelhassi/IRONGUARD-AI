CREATE TABLE IF NOT EXISTS remediations (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id              UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    project_id           UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    status               TEXT NOT NULL DEFAULT 'queued'
                         CHECK (status IN ('queued', 'running', 'completed', 'partial', 'failed')),
    provider             TEXT NOT NULL DEFAULT 'openrouter'
                         CHECK (provider IN ('openrouter', 'gemini', 'ollama', 'dry-run')),
    only_files           TEXT[] NOT NULL DEFAULT '{}',
    max_retries          INT NOT NULL DEFAULT 2 CHECK (max_retries BETWEEN 0 AND 5),
    max_batches          INT CHECK (max_batches IS NULL OR max_batches BETWEEN 1 AND 50),
    include_dependencies BOOLEAN NOT NULL DEFAULT TRUE,
    attempts             INT NOT NULL DEFAULT 0,
    worker_id            TEXT,
    heartbeat_at         TIMESTAMPTZ,
    patch_available      BOOLEAN NOT NULL DEFAULT FALSE,
    patch_path           TEXT,
    report_path          TEXT,
    counts_json          JSONB NOT NULL DEFAULT '{}'::jsonb,
    report_json          JSONB,
    error_message        TEXT,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at           TIMESTAMPTZ,
    finished_at          TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_remediations_queue
    ON remediations (status, created_at) WHERE status = 'queued';
CREATE INDEX IF NOT EXISTS idx_remediations_scan
    ON remediations (scan_id, created_at DESC);