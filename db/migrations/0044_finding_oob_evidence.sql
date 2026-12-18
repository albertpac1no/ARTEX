-- OOB (DNSLog/Interactsh) callback evidence bound to a finding.
-- Supporting evidence only: binding never changes verification_status on its
-- own; a finding still needs bound traffic / quote for "verified".
CREATE TABLE IF NOT EXISTS finding_oob_evidence (
    id BIGSERIAL PRIMARY KEY,
    finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    task_id BIGINT NOT NULL,
    fact_id BIGINT,
    allocation_id TEXT NOT NULL DEFAULT '',
    host TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL DEFAULT '',
    observed_at TIMESTAMPTZ,
    note TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (finding_id, allocation_id, host)
);
CREATE INDEX IF NOT EXISTS finding_oob_evidence_finding_idx ON finding_oob_evidence (finding_id);
CREATE INDEX IF NOT EXISTS finding_oob_evidence_task_idx ON finding_oob_evidence (task_id);
