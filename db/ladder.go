package db

import (
	"database/sql"
	"encoding/json"
	"time"
)

// LadderSettings is the per-task opt-in for the deterministic escalation
// ladder. Zero value = disabled (the default).
type LadderSettings struct {
	Enabled              bool   `json:"enabled"`
	Thresholds           string `json:"thresholds,omitempty"`
	EscalationProfileIDs []int  `json:"escalation_profile_ids,omitempty"`
}

// LadderGoalState is one open goal's ladder tracker.
type LadderGoalState struct {
	GoalID            int64  `json:"goal_id"`
	GoalText          string `json:"goal_text,omitempty"`
	FirstDispatchedAt string `json:"first_dispatched_at"`
	ReBriefs          int    `json:"re_briefs"`
	Escalations       int    `json:"escalations"`
	Parked            bool   `json:"parked"`
	ParkReason        string `json:"park_reason,omitempty"`
}

func (s *ExplorationStore) GetLadderSettings() (LadderSettings, error) {
	var out LadderSettings
	var raw []byte
	err := s.db.QueryRow(`SELECT enabled, thresholds, escalation_profile_ids FROM exploration_ladder_settings WHERE exploration_id=$1`, s.expID).
		Scan(&out.Enabled, &out.Thresholds, &raw)
	if err == sql.ErrNoRows {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out.EscalationProfileIDs)
	}
	return out, nil
}

func (s *ExplorationStore) SetLadderSettings(in LadderSettings) error {
	ids := in.EscalationProfileIDs
	if ids == nil {
		ids = []int{}
	}
	raw, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO exploration_ladder_settings(exploration_id, enabled, thresholds, escalation_profile_ids, updated_at)
		VALUES ($1,$2,$3,$4::jsonb,now())
		ON CONFLICT (exploration_id) DO UPDATE SET enabled=EXCLUDED.enabled, thresholds=EXCLUDED.thresholds,
		escalation_profile_ids=EXCLUDED.escalation_profile_ids, updated_at=now()`, s.expID, in.Enabled, in.Thresholds, string(raw))
	return err
}

// TouchLadderGoal creates the tracker row (first_dispatched_at=now) if absent
// and returns the current state.
func (s *ExplorationStore) TouchLadderGoal(goalID int64, now time.Time) (LadderGoalState, error) {
	_, err := s.db.Exec(`INSERT INTO exploration_ladder_state(exploration_id, goal_id, first_dispatched_at) VALUES ($1,$2,$3)
		ON CONFLICT (exploration_id, goal_id) DO NOTHING`, s.expID, goalID, now.UTC())
	if err != nil {
		return LadderGoalState{}, err
	}
	var st LadderGoalState
	var first time.Time
	err = s.db.QueryRow(`SELECT goal_id, first_dispatched_at, re_briefs, escalations, parked, park_reason
		FROM exploration_ladder_state WHERE exploration_id=$1 AND goal_id=$2`, s.expID, goalID).
		Scan(&st.GoalID, &first, &st.ReBriefs, &st.Escalations, &st.Parked, &st.ParkReason)
	if err != nil {
		return st, err
	}
	st.FirstDispatchedAt = first.UTC().Format(time.RFC3339Nano)
	return st, nil
}

// RecordLadderStep applies one step: "re-brief" bumps re_briefs, "escalate"
// bumps escalations, "park" marks the tracker parked with the reason.
func (s *ExplorationStore) RecordLadderStep(goalID int64, step, reason string, now time.Time) error {
	switch step {
	case "re-brief":
		_, err := s.db.Exec(`UPDATE exploration_ladder_state SET re_briefs=re_briefs+1, updated_at=now() WHERE exploration_id=$1 AND goal_id=$2`, s.expID, goalID)
		return err
	case "escalate":
		_, err := s.db.Exec(`UPDATE exploration_ladder_state SET escalations=escalations+1, updated_at=now() WHERE exploration_id=$1 AND goal_id=$2`, s.expID, goalID)
		return err
	case "park":
		_, err := s.db.Exec(`UPDATE exploration_ladder_state SET parked=true, park_reason=$3, updated_at=now() WHERE exploration_id=$1 AND goal_id=$2`, s.expID, goalID, reason)
		return err
	default:
		return nil
	}
}

// LadderStates lists all trackers for the exploration (ordered by goal id).
func (s *ExplorationStore) LadderStates() ([]LadderGoalState, error) {
	rows, err := s.db.Query(`SELECT goal_id, first_dispatched_at, re_briefs, escalations, parked, park_reason
		FROM exploration_ladder_state WHERE exploration_id=$1 ORDER BY goal_id`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LadderGoalState{}
	for rows.Next() {
		var st LadderGoalState
		var first time.Time
		if err := rows.Scan(&st.GoalID, &first, &st.ReBriefs, &st.Escalations, &st.Parked, &st.ParkReason); err != nil {
			return nil, err
		}
		st.FirstDispatchedAt = first.UTC().Format(time.RFC3339Nano)
		out = append(out, st)
	}
	return out, rows.Err()
}

// ResetLadder clears all trackers (used when the operator re-arms a task).
func (s *ExplorationStore) ResetLadder() error {
	_, err := s.db.Exec(`DELETE FROM exploration_ladder_state WHERE exploration_id=$1`, s.expID)
	return err
}
