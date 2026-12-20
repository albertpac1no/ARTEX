package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	pgdb "github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// Phase 5: RoE time windows. A task whose action policy carries
// authorized_windows / blackout_windows is auto-paused by the scheduler while
// the current time is outside an authorized window or inside a blackout, and
// auto-resumed at the next allowed boundary. An operator pause is never touched.

// errOutsideAuthorizedWindow is returned by a manual resume outside the window.
type errOutsideAuthorizedWindow struct {
	Reason        string
	NextAllowedAt *time.Time
}

func (e *errOutsideAuthorizedWindow) Error() string {
	msg := "outside_authorized_window: the action policy does not allow running now (" + e.Reason + ")"
	if e.NextAllowedAt != nil {
		msg += "; next allowed at " + e.NextAllowedAt.UTC().Format(time.RFC3339)
	}
	return msg
}

// manualResumeAllowed evaluates the task's time windows for an operator resume.
func (s *Server) manualResumeAllowed(t *Task) error {
	policy, err := t.Store.GetActionPolicy()
	if err != nil {
		return nil // an unreadable policy is not a window restriction
	}
	st, err := policy.WindowStateAt(time.Now())
	if err != nil {
		return nil
	}
	if !st.Allowed {
		return &errOutsideAuthorizedWindow{Reason: st.Reason, NextAllowedAt: st.NextAllowedAt}
	}
	return nil
}

// reconcileRoEWindows runs on every scheduler tick and once on startup.
func (s *Server) reconcileRoEWindows() {
	if s.m.pg == nil {
		return
	}
	ids, err := s.m.pg.ListWindowMonitoredTaskIDs()
	if err != nil {
		log.Printf("[roe-window] monitored tasks: %v", err)
		return
	}
	now := time.Now()
	for _, id := range ids {
		t, ok := s.m.Task(strconv.FormatInt(id, 10))
		if !ok || t == nil {
			continue
		}
		policy, err := t.Store.GetActionPolicy()
		if err != nil {
			continue
		}
		if len(policy.AuthorizedWindows) == 0 && len(policy.BlackoutWindows) == 0 {
			continue
		}
		st, err := policy.WindowStateAt(now)
		if err != nil {
			continue // invalid policy: validation should have refused it; do not act on it
		}
		lifecycle := t.lifecycleSnapshot()
		if isTerminalStatus(lifecycle.Status) {
			continue
		}
		if !st.Allowed {
			if lifecycle.Paused {
				continue // operator pause or already window-paused
			}
			s.applyWindowPause(t, &st)
			continue
		}
		if lifecycle.Paused && lifecycle.PauseCause == pgdb.PauseCauseRoETimeWindow {
			if lifecycle.AutoResumeAt > 0 && time.Unix(lifecycle.AutoResumeAt, 0).After(now) {
				continue
			}
			if _, err := s.applyTaskControlWithCause(t, "resume", agent.AbortRoETimeWindow); err != nil {
				log.Printf("[roe-window] auto-resume task %s: %v", t.ID, err)
				continue
			}
			_ = s.m.pg.ClearTaskAutoResumeMetadata(id)
			_ = s.m.pg.InsertTaskScheduleEvent(id, "auto_resumed", st.Reason, nil, map[string]any{"window_state": st})
			log.Printf("[roe-window] task %s auto-resumed (window open)", t.ID)
		}
	}
}

func (s *Server) applyWindowPause(t *Task, st *db.WindowState) {
	s.concMu.Lock()
	current, exists := s.m.Task(t.ID)
	if !exists || current != t || s.engine.IsDeleting(t.ID) {
		s.concMu.Unlock()
		return
	}
	if s.engine.beginTaskOperation(t.ID) {
		_ = s.engine.pause(t.ID, agent.AbortRoETimeWindow)
		s.engine.decInflight(t.ID)
	}
	s.concMu.Unlock()
	paused, err := s.m.ApplyTaskWindowPause(t.ID, st.NextAllowedAt)
	if err != nil {
		log.Printf("[roe-window] pause task %s: %v", t.ID, err)
		return
	}
	if !paused {
		return // already paused by the operator
	}
	s.cancelTaskChat(t.ID, agent.AbortChatPausedWithTask)
	_ = s.m.pg.InsertTaskScheduleEvent(taskIDOf(t.ID), "auto_paused", st.Reason, st.NextAllowedAt, map[string]any{"window_state": st})
	log.Printf("[roe-window] task %s auto-paused (%s)", t.ID, st.Reason)
}

// roeInternalTools stay available while the window is closed: they read or write
// ARTEX's own graph and never touch the target.
var roeInternalTools = map[string]bool{
	"Skill": true, "search_skills": true, "TodoWrite": true, "ask_operator": true, "ask_user": true,
	"record_fact": true, "add_intent": true, "update_intent": true, "list_intents": true, "pause_task": true,
	"report_finding": true, "update_finding_report": true, "submit_verification_assessment": true,
	"get_task_node_detail": true, "list_task_findings": true, "list_findings": true, "get_task_graph": true,
	"get_task_worker_trace": true, "list_task_worker_traces": true, "search_task_worker_traces": true,
	"list_tasks": true, "get_finding_traffic": true, "traffic_search": true, "traffic_get": true,
	"traffic_blob": true, "traffic_messages": true, "bind_finding_traffic": true, "list_assets": true,
	"list_goals": true, "get_goals": true, "add_hint": true, "set_constraints": true, "list_constraints": true,
	"add_task_hint": true, "record_lesson": true, "wait_for_lease": true, "mutation_leases": true, "lease_status": true,
	"spawn_task": true, "set_goals": true, "insert_assets": true, "ask_operator_question": true,
	"update_finding_status": true, "list_task_goals": true, "sleep": true, "Think": true,
}

// roeWindowGuard wraps target-facing tools: while the task's time window is
// closed the call is refused with window_closed and the next allowed time.
func roeWindowGuard(t actool.CoreTool, evaluate func(context.Context) (*db.WindowState, error)) actool.CoreTool {
	if roeInternalTools[t.Name()] {
		return t
	}
	return &windowGuardedTool{CoreTool: t, evaluate: evaluate}
}

type windowGuardedTool struct {
	actool.CoreTool
	evaluate func(context.Context) (*db.WindowState, error)
}

func (g *windowGuardedTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if st, err := g.evaluate(ctx); err == nil && st != nil && !st.Allowed {
		msg := fmt.Sprintf("window_closed: the task's RoE time windows do not allow target-facing work now (%s)", st.Reason)
		if st.NextAllowedAt != nil {
			msg += "; next allowed at " + st.NextAllowedAt.UTC().Format(time.RFC3339)
		}
		msg += ". Internal graph/evidence tools remain available; the task auto-resumes when the window opens."
		return actool.Errorf(msg), nil
	}
	return g.CoreTool.Call(ctx, in, tc)
}

// getTaskScheduleEvents serves GET /api/tasks/{id}/schedule-events.
func (s *Server) getTaskScheduleEvents(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	id, _ := strconv.ParseInt(t.ID, 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	events, err := s.m.pg.ListTaskScheduleEvents(id, limit)
	if err != nil {
		writeErr(w, 500, "failed to load schedule events")
		return
	}
	writeJSON(w, 200, map[string]any{"events": events})
}

func taskIDOf(id string) int64 {
	n, _ := strconv.ParseInt(id, 10, 64)
	return n
}
