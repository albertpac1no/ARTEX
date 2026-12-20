package db

import (
	"encoding/json"
	"time"
)

// PromptInjectionEvent is one audit row of the Phase 5 detector: hash and
// bounded excerpts only, never the raw target output.
type PromptInjectionEvent struct {
	ID            int64           `json:"id"`
	TaskID        int64           `json:"task_id"`
	ExplorationID int64           `json:"exploration_id"`
	IntentID      int64           `json:"intent_id"`
	SessionID     string          `json:"session_id"`
	Tool          string          `json:"tool"`
	SourceKind    string          `json:"source_kind"`
	SourceRef     string          `json:"source_ref"`
	Risk          string          `json:"risk"`
	Categories    json.RawMessage `json:"categories"`
	Matches       json.RawMessage `json:"matches"`
	MatchCount    int             `json:"match_count"`
	Action        string          `json:"action"`
	RawSHA256     string          `json:"raw_sha256"`
	CreatedAt     time.Time       `json:"created_at"`
}

// InsertPromptInjectionEvent appends one audit row (best-effort for callers).
func (d *DB) InsertPromptInjectionEvent(e *PromptInjectionEvent) error {
	if e.SourceKind == "" {
		e.SourceKind = "tool_result"
	}
	if e.Action == "" {
		e.Action = "tagged"
	}
	_, err := d.Exec(`INSERT INTO prompt_injection_events
		(task_id, exploration_id, intent_id, session_id, tool, source_kind, source_ref, risk, categories, matches, match_count, action, raw_sha256)
		VALUES (NULLIF($1,0),NULLIF($2,0),NULLIF($3,0),$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		e.TaskID, e.ExplorationID, e.IntentID, e.SessionID, cutText(e.Tool, 128), e.SourceKind, cutText(e.SourceRef, 256),
		e.Risk, string(jsonbClean(e.Categories)), string(jsonbClean(e.Matches)), e.MatchCount, e.Action, e.RawSHA256)
	return err
}

// ListPromptInjectionEvents returns a task's injection events, newest first.
func (d *DB) ListPromptInjectionEvents(taskID int64, limit int) ([]*PromptInjectionEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.Query(`SELECT id, COALESCE(task_id,0), COALESCE(exploration_id,0), COALESCE(intent_id,0), session_id, tool, source_kind, source_ref,
		risk, categories, matches, match_count, action, raw_sha256, created_at
		FROM prompt_injection_events WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*PromptInjectionEvent{}
	for rows.Next() {
		var e PromptInjectionEvent
		if err := rows.Scan(&e.ID, &e.TaskID, &e.ExplorationID, &e.IntentID, &e.SessionID, &e.Tool, &e.SourceKind, &e.SourceRef,
			&e.Risk, &e.Categories, &e.Matches, &e.MatchCount, &e.Action, &e.RawSHA256, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &e)
	}
	return out, rows.Err()
}
