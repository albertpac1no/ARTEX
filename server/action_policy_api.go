package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// getActionPolicy serves GET /api/tasks/{id}/action-policy.
func (s *Server) getActionPolicy(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	p, err := t.Store.GetActionPolicy()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	body, _ := json.Marshal(p)
	var out map[string]any
	_ = json.Unmarshal(body, &out)
	// Phase 5: the evaluated time-window state at the time of the request.
	out["window_state"] = map[string]any{"allowed": true, "reason": "unrestricted"}
	if len(p.AuthorizedWindows) > 0 || len(p.BlackoutWindows) > 0 {
		if st, err := p.WindowStateAt(time.Now()); err == nil {
			out["window_state"] = st
		} else {
			out["window_state"] = map[string]any{"allowed": false, "reason": "invalid_policy"}
		}
	}
	writeJSON(w, 200, out)
}

// putActionPolicy serves PUT /api/tasks/{id}/action-policy. Unknown fields are
// rejected, the policy is validated, stored, and an audit activity row is added.
func (s *Server) putActionPolicy(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "Task is being deleted; cannot update action policy")
		return
	}
	defer s.engine.decInflight(t.ID)
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		writeErr(w, 400, "cannot read body")
		return
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var p db.ActionPolicy
	if err := dec.Decode(&p); err != nil {
		writeErr(w, 400, "invalid action policy: "+err.Error())
		return
	}
	if err := p.Validate(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := t.Store.SetActionPolicy(p, "operator"); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if id, err := strconv.ParseInt(t.ID, 10, 64); err == nil {
		_ = s.m.pg.InsertTaskScheduleEvent(id, "policy_updated", "operator", nil, map[string]any{
			"authorized_windows": len(p.AuthorizedWindows), "blackout_windows": len(p.BlackoutWindows)})
	}
	go s.reconcileRoEWindows() // a window that just closed pauses the task now
	raw, _ := json.Marshal(p)
	_, _ = t.Store.AppendActivity(db.Activity{Worker: "system", Kind: "action_policy", Tool: "action_policy", Summary: "action policy updated by operator", Metadata: raw})
	writeJSON(w, 200, p)
}

// actionPolicyTool is the read-only host tool the planner/worker call to see
// the current task's typed policy (in addition to the constraint prompt block).
func (s *Server) actionPolicyTool() actool.CoreTool {
	return wrTool("action_policy",
		"Read the current task's typed destructive-action / scope policy (credential spraying, foothold, lateral movement, on-chain broadcast, delete/PII restrictions, live account limit, paid orders, scan duration/USD caps, C2 host, origin probe/CF bypass). Always honour it before acting; it complements the operation constraints in the prompt. Read-only.",
		objSchema(map[string]any{}), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID <= 0 || s.m == nil || s.m.pg == nil {
				return actool.Errorf("action_policy requires task context and a database"), nil
			}
			p, err := s.m.pg.GetActionPolicyByTask(ri.TaskID)
			if err != nil {
				return actool.Errorf("action policy unavailable: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"policy": p, "summary": p.Summary()})
		})
}

// seedActionPolicy registers the action_policy tool with the default bindings.
func (s *Server) seedActionPolicy() error {
	t := s.actionPolicyTool()
	schema, _ := json.Marshal(t.InputSchema())
	return s.m.pg.SeedTool(t.Name(), t.Description(), schema, json.RawMessage(`["worker","planner","pentest","assistant"]`))
}
