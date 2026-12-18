-- Visual / browser evidence artifacts bound to findings (Cerberos port, Phase 2).
-- Supporting evidence only: artifacts never change verification_status on their own.
CREATE TABLE IF NOT EXISTS finding_artifacts (
    id BIGSERIAL PRIMARY KEY,
    finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    task_id BIGINT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('screenshot','dom','console','trace','replay_script','other')),
    mime TEXT NOT NULL,
    filename TEXT NOT NULL DEFAULT '',
    size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
    sha256 TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (finding_id, sha256)
);
CREATE INDEX IF NOT EXISTS finding_artifacts_finding_idx ON finding_artifacts (finding_id);
CREATE INDEX IF NOT EXISTS finding_artifacts_task_idx ON finding_artifacts (task_id);
