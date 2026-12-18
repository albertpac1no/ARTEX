-- Typed destructive-action / scope policy per task (Cerberos scope manifest fields).
-- Additive: a missing row means the zero-value policy (no typed restrictions).
CREATE TABLE IF NOT EXISTS task_action_policy (
    exploration_id BIGINT PRIMARY KEY REFERENCES explorations(id) ON DELETE CASCADE,
    policy         JSONB NOT NULL DEFAULT '{}'::jsonb,
    origin         TEXT NOT NULL DEFAULT '',
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
