package db

import (
	"database/sql"
	"encoding/json"
	"time"
)

// PauseCauseRoETimeWindow is the task pause_cause set by the time-window
// scheduler. Only tasks with this cause are auto-resumed by the scheduler.
const PauseCauseRoETimeWindow = "roe_time_window"

// PauseCauseUser is the pause cause of an operator pause.
const PauseCauseUser = "user"

// TaskScheduleEvent is one row of the RoE time-window audit trail.
type TaskScheduleEvent struct {
	ID        int64           `json:"id"`
	TaskID    int64           `json:"task_id"`
	Event     string          `json:"event"`
	Reason    string          `json:"reason"`
	ResumeAt  *time.Time      `json:"resume_at,omitempty"`
	Details   json.RawMessage `json:"details,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
}

// InsertTaskScheduleEvent appends a schedule audit row.
func (d *DB) InsertTaskScheduleEvent(taskID int64, event, reason string, resumeAt *time.Time, details any) error {
	raw := []byte("{}")
	if details != nil {
		if b, err := json.Marshal(details); err == nil {
			raw = jsonbClean(b)
		}
	}
	_, err := d.Exec(`INSERT INTO task_schedule_events(task_id,event,reason,resume_at,details) VALUES($1,$2,$3,$4,$5)`,
		taskID, event, reason, resumeAt, string(raw))
	return err
}

// ListTaskScheduleEvents returns the newest schedule events for a task.
func (d *DB) ListTaskScheduleEvents(taskID int64, limit int) ([]TaskScheduleEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.Query(`SELECT id,task_id,event,reason,resume_at,details,created_at FROM task_schedule_events WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskScheduleEvent{}
	for rows.Next() {
		var e TaskScheduleEvent
		var resume sql.NullTime
		var details []byte
		if err := rows.Scan(&e.ID, &e.TaskID, &e.Event, &e.Reason, &resume, &details, &e.CreatedAt); err != nil {
			return nil, err
		}
		if resume.Valid {
			t := resume.Time
			e.ResumeAt = &t
		}
		e.Details = details
		out = append(out, e)
	}
	return out, rows.Err()
}

// MarkTaskWindowPaused atomically pauses a not-yet-paused non-terminal task
// with pause_cause='roe_time_window'. An operator-paused task is left alone,
// so the scheduler never claims or auto-resumes it.
func (d *DB) MarkTaskWindowPaused(taskID int64, autoResumeAt *time.Time) (bool, error) {
	res, err := d.Exec(`UPDATE tasks SET paused=true, queued=false, queued_at=NULL,
		paused_at=COALESCE(paused_at,now()), pause_cause=$2, auto_resume_at=$3
		WHERE id=$1 AND deleted_at IS NULL AND paused=false
		  AND status NOT IN ('done','failed','timeout')`, taskID, PauseCauseRoETimeWindow, autoResumeAt)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// SetTaskPauseCause updates the pause metadata without changing paused state.
// Used by manual resume/pause bookkeeping and tests.
func (d *DB) SetTaskPauseCause(taskID int64, cause string, autoResumeAt *time.Time) error {
	_, err := d.Exec(`UPDATE tasks SET pause_cause=$2, auto_resume_at=$3 WHERE id=$1`, taskID, cause, autoResumeAt)
	return err
}

// ClearTaskAutoResumeMetadata clears the auto-pause cause/resume timestamp on a
// task leaving the paused state.
func (d *DB) ClearTaskAutoResumeMetadata(taskID int64) error {
	_, err := d.Exec(`UPDATE tasks SET pause_cause='', auto_resume_at=NULL WHERE id=$1`, taskID)
	return err
}

// GetTaskPauseState returns the persisted pause metadata.
func (d *DB) GetTaskPauseState(taskID int64) (paused bool, cause string, autoResumeAt *time.Time, err error) {
	var resume sql.NullTime
	err = d.QueryRow(`SELECT paused, COALESCE(pause_cause,''), auto_resume_at FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&paused, &cause, &resume)
	if resume.Valid {
		t := resume.Time
		autoResumeAt = &t
	}
	return
}

// ListDueWindowAutoResumes returns window-paused tasks whose auto_resume_at is
// due (or null) so the scheduler can re-evaluate them.
func (d *DB) ListDueWindowAutoResumes(now time.Time, limit int) ([]int64, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`SELECT id FROM tasks
		WHERE deleted_at IS NULL AND paused AND pause_cause=$1
		  AND status NOT IN ('done','failed','timeout')
		  AND (auto_resume_at IS NULL OR auto_resume_at <= $2)
		ORDER BY auto_resume_at NULLS FIRST, id LIMIT $3`, PauseCauseRoETimeWindow, now.UTC(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// ListWindowMonitoredTaskIDs returns non-terminal task ids that either are
// already window-paused or belong to an exploration with a time-window policy.
func (d *DB) ListWindowMonitoredTaskIDs() ([]int64, error) {
	rows, err := d.Query(`SELECT t.id FROM tasks t
		LEFT JOIN task_action_policy p ON p.exploration_id=t.exploration_id
		WHERE t.deleted_at IS NULL AND t.status NOT IN ('done','failed','timeout')
		  AND (t.pause_cause=$1 OR (p.policy ? 'authorized_windows') OR (p.policy ? 'blackout_windows'))
		ORDER BY t.id`, PauseCauseRoETimeWindow)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
