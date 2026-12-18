-- Cost guard + endgame reconciliation (Cerberos port, Phase 1).
-- Per-task USD budget ceiling (0 = unlimited, the default: behavior unchanged).
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS budget_usd DOUBLE PRECISION NOT NULL DEFAULT 0;
-- Per-profile rotation key pool (encrypted JSON array of {label, api_key}).
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS api_keys TEXT NOT NULL DEFAULT '';
-- Reconcile: verified findings of a task lookup.
CREATE INDEX IF NOT EXISTS idx_findings_task_verification ON findings(task_id, verification_status);
