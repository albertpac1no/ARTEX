-- Widen finding_artifacts.kind with `gate_report` for the six-gate crypto
-- verifier verdicts (Cerberos port, Phase 3). Supporting evidence only.
ALTER TABLE finding_artifacts DROP CONSTRAINT IF EXISTS finding_artifacts_kind_check;
ALTER TABLE finding_artifacts ADD CONSTRAINT finding_artifacts_kind_check
    CHECK (kind IN ('screenshot','dom','console','trace','replay_script','gate_report','other'));
