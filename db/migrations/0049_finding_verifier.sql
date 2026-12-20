-- Phase 5: separate verifier role, structured verification assessments and
-- deduplicated verifier/reporter job queues.
ALTER TABLE agents DROP CONSTRAINT IF EXISTS agents_role_ck;
ALTER TABLE agents ADD CONSTRAINT agents_role_ck
    CHECK (role IN ('goals','main','planner','worker','assistant','verifier'));

CREATE TABLE IF NOT EXISTS finding_assessments (
    id                    BIGSERIAL PRIMARY KEY,
    task_id               BIGINT,
    finding_id            BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    evidence_version      BIGINT NOT NULL DEFAULT 0,
    assessment_version    INTEGER NOT NULL DEFAULT 1,
    outcome               TEXT NOT NULL CHECK (outcome IN ('confirmed','refuted','inconclusive','blocked')),
    seven_questions       JSONB NOT NULL DEFAULT '{}'::jsonb,
    counterevidence       TEXT NOT NULL DEFAULT '',
    confidence            INTEGER NOT NULL DEFAULT 0 CHECK (confidence BETWEEN 0 AND 100),
    confidence_rationale  TEXT NOT NULL DEFAULT '',
    cvss_vector           TEXT NOT NULL DEFAULT '',
    cvss_score            DOUBLE PRECISION NOT NULL DEFAULT 0,
    severity_recommended  TEXT NOT NULL DEFAULT '',
    positive_traffic_ids  JSONB NOT NULL DEFAULT '[]'::jsonb,
    negative_traffic_ids  JSONB NOT NULL DEFAULT '[]'::jsonb,
    success_pattern       TEXT NOT NULL DEFAULT '',
    negative_pattern      TEXT NOT NULL DEFAULT '',
    residual_uncertainty  TEXT NOT NULL DEFAULT '',
    verifier_agent        TEXT NOT NULL DEFAULT 'verifier',
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (finding_id, evidence_version, assessment_version)
);
CREATE INDEX IF NOT EXISTS idx_finding_assessments_finding ON finding_assessments(finding_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_finding_assessments_task ON finding_assessments(task_id, id DESC);

CREATE TABLE IF NOT EXISTS finding_verification_jobs (
    id              BIGSERIAL PRIMARY KEY,
    task_id         BIGINT,
    finding_id      BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    evidence_version BIGINT NOT NULL DEFAULT 0,
    status          TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending','running','done','failed','cancelled')),
    reason          TEXT NOT NULL DEFAULT '',
    attempt         INTEGER NOT NULL DEFAULT 0,
    error           TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at    TIMESTAMPTZ,
    UNIQUE (finding_id, evidence_version)
);
CREATE INDEX IF NOT EXISTS idx_finding_verif_jobs_status ON finding_verification_jobs(status, id) WHERE status IN ('pending','running');

CREATE TABLE IF NOT EXISTS finding_report_requests (
    id              BIGSERIAL PRIMARY KEY,
    task_id         BIGINT,
    finding_id      BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    evidence_version BIGINT NOT NULL DEFAULT 0,
    assessment_id   BIGINT REFERENCES finding_assessments(id) ON DELETE SET NULL,
    status          TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending','triggered','done','failed')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (finding_id, evidence_version)
);
CREATE INDEX IF NOT EXISTS idx_finding_report_requests_status ON finding_report_requests(status, id);

-- Negative-control evidence is a first-class traffic binding role. No CHECK
-- constraint existed on role before; keep it open for compatibility.
