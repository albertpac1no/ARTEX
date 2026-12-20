package server

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// revokeFact serves POST /api/tasks/{id}/facts/{fact_id}/revoke: dismisses the
// fact, blocks every intent that transitively requires it, and stops the
// workers running those intents. Body: {"reason": "..."} (required).
func (s *Server) revokeFact(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	factID, err := strconv.ParseInt(r.PathValue("fact_id"), 10, 64)
	if err != nil || factID <= 0 {
		writeErr(w, 400, "bad fact id")
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	if len([]rune(body.Reason)) < 3 {
		writeErr(w, 400, "a revocation reason of at least 3 characters is required")
		return
	}
	node, err := t.Store.GetNode(factID)
	if err != nil || node == nil || node.Kind != db.KindFact {
		writeErr(w, 404, "fact not found")
		return
	}
	blocked, err := t.Store.RevokeFact(factID, body.Reason)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	stopped := []int64{}
	for _, iid := range blocked {
		if n, _ := t.Store.GetNode(iid); n != nil && n.State == "running" {
			if err := s.engine.ControlWork(r.Context(), iid, "cancel"); err == nil {
				stopped = append(stopped, iid)
			}
		}
	}
	t.Notify()
	writeJSON(w, 200, map[string]any{"fact_id": factID, "state": "dismissed", "blocked_intents": blocked, "stopped_workers": stopped})
}
