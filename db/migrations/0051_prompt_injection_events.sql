-- Phase 5: prompt-injection detector audit. Stores hashes and bounded matched
-- excerpts only; raw target output stays in captured traffic/activity evidence.
CREATE TABLE IF NOT EXISTS prompt_injection_events (
    id            BIGSERIAL PRIMARY KEY,
    task_id       BIGINT,
    exploration_id BIGINT,
    intent_id     BIGINT,
    session_id    TEXT NOT NULL DEFAULT '',
    activity_id   BIGINT,
    tool          TEXT NOT NULL DEFAULT '',
    tool_use_id   TEXT NOT NULL DEFAULT '',
    source_kind   TEXT NOT NULL DEFAULT 'tool_result' CHECK (source_kind IN ('tool_result','derived_field')),
    source_ref    TEXT NOT NULL DEFAULT '',
    risk          TEXT NOT NULL DEFAULT 'low' CHECK (risk IN ('low','medium','high')),
    categories    JSONB NOT NULL DEFAULT '[]'::jsonb,
    matches       JSONB NOT NULL DEFAULT '[]'::jsonb,
    match_count   INTEGER NOT NULL DEFAULT 0,
    action        TEXT NOT NULL DEFAULT 'tagged' CHECK (action IN ('tagged','neutralized','both')),
    raw_sha256    TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_prompt_injection_events_task ON prompt_injection_events(task_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_prompt_injection_events_risk ON prompt_injection_events(risk, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_prompt_injection_events_exploration ON prompt_injection_events(exploration_id, id DESC);
