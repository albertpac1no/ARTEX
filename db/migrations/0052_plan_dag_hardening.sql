-- Phase 5: plan DAG dependencies, blocked codes and optimistic plan revision.
ALTER TABLE explorations ADD COLUMN IF NOT EXISTS plan_revision BIGINT NOT NULL DEFAULT 0;
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS blocked_code TEXT NOT NULL DEFAULT '';

ALTER TABLE exploration_edges DROP CONSTRAINT IF EXISTS ck_edge_rel;
ALTER TABLE exploration_edges ADD CONSTRAINT ck_edge_rel
    CHECK (rel IN ('spawns','derived_from','yields','proves','covers','requires'));

CREATE INDEX IF NOT EXISTS idx_expedges_requires ON exploration_edges(exploration_id, dst_id, rel) WHERE rel = 'requires';
CREATE INDEX IF NOT EXISTS idx_expnodes_blocked_code ON exploration_nodes(exploration_id, blocked_code) WHERE blocked_code <> '';
