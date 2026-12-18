package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
)

func TestTaskLadderAPI(t *testing.T) {
	s, token := newCFTestServer(t)
	task, err := s.m.CreateTask("ladder api", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { s.m.pg.DeleteTask(tid) })
	if _, err := task.Store.AddGoal(map[string]any{"text": "drain the vault"}, "test"); err != nil {
		t.Fatal(err)
	}
	do := func(method, path, body string) (*httptest.ResponseRecorder, ladderView) {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		var v ladderView
		if rec.Code == 200 {
			if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
				t.Fatalf("bad JSON %s: %v", rec.Body.String(), err)
			}
		}
		return rec, v
	}
	rec, v := do(http.MethodGet, "/api/tasks/"+task.ID+"/ladder", "")
	if rec.Code != 200 || v.Enabled || v.Effective || len(v.Goals) != 0 {
		t.Fatalf("default view: code=%d v=%+v body=%s", rec.Code, v, rec.Body.String())
	}
	if v.EffectiveThresholds != agent.DefaultLadderThresholds {
		t.Fatalf("default thresholds = %+v", v.EffectiveThresholds)
	}
	rec, v = do(http.MethodPut, "/api/tasks/"+task.ID+"/ladder", `{"enabled":true,"thresholds":"5m:rebrief,10m:escalate,15m:park","escalation_profile_ids":[11,15]}`)
	if rec.Code != 200 || !v.Enabled || !v.Effective || v.EffectiveThresholds.ParkMinutes != 15 || len(v.EscalationProfileIDs) != 2 {
		t.Fatalf("enable: code=%d v=%+v body=%s", rec.Code, v, rec.Body.String())
	}
	if _, err := task.Store.TouchLadderGoal(7, timeNowForTest()); err != nil {
		t.Fatal(err)
	}
	rec, v = do(http.MethodGet, "/api/tasks/"+task.ID+"/ladder", "")
	if rec.Code != 200 || len(v.Goals) != 1 || v.Goals[0].GoalID != 7 {
		t.Fatalf("after touch: code=%d v=%+v", rec.Code, v)
	}
	if rec, _ := do(http.MethodPut, "/api/tasks/"+task.ID+"/ladder", `{"thresholds":"bogus"}`); rec.Code != 400 {
		t.Fatalf("bogus thresholds code=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec, _ := do(http.MethodPut, "/api/tasks/"+task.ID+"/ladder", `{"unknown_field":1}`); rec.Code != 400 {
		t.Fatalf("unknown field code=%d", rec.Code)
	}
	rec, v = do(http.MethodPut, "/api/tasks/"+task.ID+"/ladder", `{"enabled":false,"reset":true}`)
	if rec.Code != 200 || v.Enabled || len(v.Goals) != 0 || v.Thresholds != "5m:rebrief,10m:escalate,15m:park" {
		t.Fatalf("disable+reset: code=%d v=%+v body=%s", rec.Code, v, rec.Body.String())
	}
	if rec, _ := do(http.MethodGet, "/api/tasks/nope/ladder", ""); rec.Code != 404 {
		t.Fatalf("unknown task code=%d", rec.Code)
	}
}

func timeNowForTest() time.Time { return time.Now() }
