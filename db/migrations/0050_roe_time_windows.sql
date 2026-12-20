-- Phase 5: RoE time-window auto-pause state and schedule audit trail.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS pause_cause TEXT NOT NULL DEFAULT '';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS auto_resume_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS idx_tasks_auto_resume ON tasks(auto_resume_at)
    WHERE paused AND pause_cause = 'roe_time_window' AND auto_resume_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS task_schedule_events (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    event       TEXT NOT NULL CHECK (event IN ('auto_paused','auto_resumed','resume_refused','manual_resume_refused','policy_updated')),
    reason      TEXT NOT NULL DEFAULT '',
    resume_at   TIMESTAMPTZ,
    details     JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_task_schedule_events_task ON task_schedule_events(task_id, id DESC);
