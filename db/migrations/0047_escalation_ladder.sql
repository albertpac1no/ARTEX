-- Deterministic escalation ladder (Cerberos port, Phase 4). Opt-in per task:
-- off by default unless the task's settings row enables it (or the operator
-- sets ARTEX_ESCALATION_LADDER to an explicit threshold spec).
CREATE TABLE IF NOT EXISTS exploration_ladder_settings (
    exploration_id        BIGINT PRIMARY KEY REFERENCES explorations(id) ON DELETE CASCADE,
    enabled               BOOLEAN NOT NULL DEFAULT false,
    thresholds            TEXT NOT NULL DEFAULT '',
    escalation_profile_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS exploration_ladder_state (
    exploration_id     BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    goal_id            BIGINT NOT NULL,
    first_dispatched_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    re_briefs          INT NOT NULL DEFAULT 0,
    escalations        INT NOT NULL DEFAULT 0,
    parked             BOOLEAN NOT NULL DEFAULT false,
    park_reason        TEXT NOT NULL DEFAULT '',
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (exploration_id, goal_id)
);
