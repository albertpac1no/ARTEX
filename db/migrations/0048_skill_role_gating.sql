-- Phase 5: skill-role gating audit on the call ledger.
-- Denied calls keep the skill row (found=true when the skill exists) and record why.
ALTER TABLE skill_usage ADD COLUMN IF NOT EXISTS allowed BOOLEAN NOT NULL DEFAULT true;
ALTER TABLE skill_usage ADD COLUMN IF NOT EXISTS denied_reason TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_skill_usage_denied ON skill_usage(skill, ts DESC) WHERE NOT allowed;
