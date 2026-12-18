package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

type ladderView struct {
	TaskID               string                 `json:"task_id"`
	Enabled              bool                   `json:"enabled"`
	Thresholds           string                 `json:"thresholds,omitempty"`
	EscalationProfileIDs []int                  `json:"escalation_profile_ids"`
	Effective            bool                   `json:"effective_enabled"`
	EffectiveThresholds  agent.LadderThresholds `json:"effective_thresholds"`
	Goals                []db.LadderGoalState   `json:"goals"`
}

func (s *Server) ladderViewFor(t *Task) (ladderView, error) {
	settings, err := t.Store.GetLadderSettings()
	if err != nil {
		return ladderView{}, err
	}
	enabled, th := agent.ResolveLadderConfig(settings.Enabled, settings.Thresholds)
	states, err := t.Store.LadderStates()
	if err != nil {
		return ladderView{}, err
	}
	// Join goal text from open goals when available (best effort).
	goals, _ := t.Store.PlanningGoalsContext(context.Background(), 500)
	text := map[int64]string{}
	for _, g := range goals {
		if g == nil {
			continue
		}
		var p struct {
			Text string `json:"text"`
		}
		if json.Unmarshal(g.Payload, &p) == nil {
			text[g.ID] = p.Text
		}
	}
	for i := range states {
		states[i].GoalText = text[states[i].GoalID]
	}
	ids := settings.EscalationProfileIDs
	if ids == nil {
		ids = []int{}
	}
	return ladderView{TaskID: t.ID, Enabled: settings.Enabled, Thresholds: settings.Thresholds,
		EscalationProfileIDs: ids, Effective: enabled, EffectiveThresholds: th, Goals: states}, nil
}

func (s *Server) getTaskLadder(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	v, err := s.ladderViewFor(t)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, v)
}

// putTaskLadder enables/disables the deterministic escalation ladder for a
// task (off by default), configures thresholds and escalation profile ids, or
// resets the per-goal trackers.
func (s *Server) putTaskLadder(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		writeErr(w, 400, "cannot read body")
		return
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var in struct {
		Enabled              *bool  `json:"enabled"`
		Thresholds           string `json:"thresholds"`
		EscalationProfileIDs []int  `json:"escalation_profile_ids"`
		Reset                bool   `json:"reset"`
	}
	if err := dec.Decode(&in); err != nil {
		writeErr(w, 400, "invalid ladder settings: "+err.Error())
		return
	}
	if strings.TrimSpace(in.Thresholds) != "" {
		if _, err := agent.ParseLadderThresholds(in.Thresholds); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	cur, err := t.Store.GetLadderSettings()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	next := cur
	if in.Enabled != nil {
		next.Enabled = *in.Enabled
	}
	if in.Thresholds != "" || strings.Contains(string(body), `"thresholds":""`) {
		next.Thresholds = strings.TrimSpace(in.Thresholds)
	}
	if in.EscalationProfileIDs != nil {
		next.EscalationProfileIDs = in.EscalationProfileIDs
	}
	if err := t.Store.SetLadderSettings(next); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if in.Reset {
		if err := t.Store.ResetLadder(); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	raw, _ := json.Marshal(next)
	_, _ = t.Store.AppendActivity(db.Activity{Worker: "system", Kind: "escalation_ladder", Tool: "ladder", Summary: "escalation ladder settings updated by operator", Metadata: raw})
	v, err := s.ladderViewFor(t)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, v)
}
