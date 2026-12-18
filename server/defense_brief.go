package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
	actool "github.com/Autumn-27/norma/tool"
)

// getFindingDefenseBrief serves GET /api/findings/{id}/defense-brief: the
// deterministic defensive recommendations for one standalone finding.
func (s *Server) getFindingDefenseBrief(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	brief := report.BuildDefenseBrief(f, time.Now())
	writeJSON(w, 200, brief)
}

// getTaskDefenseBrief serves GET /api/tasks/{id}/defense-brief: the grouped
// defensive hand-off for every finding of the task, with a Markdown rendering.
func (s *Server) getTaskDefenseBrief(w http.ResponseWriter, r *http.Request) {
	taskID := strings.TrimSpace(r.PathValue("id"))
	if taskID == "" {
		writeErr(w, 400, "bad task id")
		return
	}
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	if _, err := strconv.ParseInt(taskID, 10, 64); err != nil {
		writeErr(w, 400, "bad task id")
		return
	}
	findings, err := s.m.pg.ListFindingsFiltered(db.FindingFilter{TaskID: taskID, Sort: "severity"}, 500)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	brief := report.BuildTaskDefenseBrief(taskID, findings, time.Now())
	writeJSON(w, 200, brief)
}

// toolDefenseBrief is the agent-facing wrapper around both brief endpoints.
func (s *Server) toolDefenseBrief() actool.CoreTool {
	return roTool("defense_brief",
		"Get a deterministic defensive remediation brief (no LLM): what to change to remove the root cause, fix hints and verification hints. Call with finding_id for one finding (after confirming it), or with neither argument for a grouped Markdown brief of all findings in the current task. The brief is supporting material and never changes finding verification status.",
		objSchema(map[string]any{
			"finding_id": map[string]any{"type": "integer", "description": "optional: standalone finding record id (findings row id, not the exploration node id)"},
		}),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				FindingID int64 `json:"finding_id"`
			}
			if len(raw) > 0 && strings.TrimSpace(string(raw)) != "" && string(raw) != "null" {
				if err := json.Unmarshal(raw, &args); err != nil {
					return actool.Errorf("invalid defense_brief arguments: " + err.Error()), nil
				}
			}
			if s.m.pg == nil {
				return actool.Errorf("database unavailable"), nil
			}
			if args.FindingID > 0 {
				if err := s.agentFindingTrafficAccess(ctx, args.FindingID, false); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				f, err := s.m.pg.GetFinding(args.FindingID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if f == nil {
					return actool.Errorf("finding not found"), nil
				}
				return jsonResult(report.BuildDefenseBrief(f, time.Now()))
			}
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID <= 0 {
				return actool.Errorf("defense_brief needs finding_id or a task run context; call it from a task or pass finding_id"), nil
			}
			taskID := strconv.FormatInt(ri.TaskID, 10)
			findings, err := s.m.pg.ListFindingsFiltered(db.FindingFilter{TaskID: taskID, Sort: "severity"}, 500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(report.BuildTaskDefenseBrief(taskID, findings, time.Now()))
		})
}

func (s *Server) seedDefenseBrief() error {
	t := s.toolDefenseBrief()
	schema, _ := json.Marshal(t.InputSchema())
	if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, json.RawMessage(`["worker","planner","pentest","assistant"]`)); err != nil {
		return err
	}
	if reporter, _ := s.m.pg.GetAgentByKey("reporter"); reporter != nil {
		if err := s.m.pg.AddAgentToToolBinding("reporter", []string{t.Name()}); err != nil {
			log.Printf("[seed] reporter defense_brief binding: %v", err)
		}
	}
	return nil
}
