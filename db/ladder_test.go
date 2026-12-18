package db

import (
	"testing"
	"time"
)

func TestLadderSettingsAndState(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTask("ladder test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	s := d.Exploration(task.ExplorationID)

	// Default: disabled, no trackers.
	got, err := s.GetLadderSettings()
	if err != nil || got.Enabled || got.Thresholds != "" || len(got.EscalationProfileIDs) != 0 {
		t.Fatalf("default settings = %+v err=%v", got, err)
	}
	states, err := s.LadderStates()
	if err != nil || len(states) != 0 {
		t.Fatalf("default states = %+v err=%v", states, err)
	}
	want := LadderSettings{Enabled: true, Thresholds: "5m:rebrief,10m:escalate,15m:park", EscalationProfileIDs: []int{11, 15}}
	if err := s.SetLadderSettings(want); err != nil {
		t.Fatal(err)
	}
	got, err = s.GetLadderSettings()
	if err != nil || !got.Enabled || got.Thresholds != want.Thresholds || len(got.EscalationProfileIDs) != 2 || got.EscalationProfileIDs[1] != 15 {
		t.Fatalf("roundtrip settings = %+v err=%v", got, err)
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	st, err := s.TouchLadderGoal(42, now)
	if err != nil || st.GoalID != 42 || st.ReBriefs != 0 || st.Escalations != 0 || st.Parked || st.FirstDispatchedAt == "" {
		t.Fatalf("touch = %+v err=%v", st, err)
	}
	// A later touch keeps the original first_dispatched_at.
	st2, err := s.TouchLadderGoal(42, now.Add(time.Hour))
	if err != nil || st2.FirstDispatchedAt != st.FirstDispatchedAt {
		t.Fatalf("second touch reset the clock: %+v vs %+v", st2, st)
	}
	if err := s.RecordLadderStep(42, "re-brief", "", now); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordLadderStep(42, "re-brief", "", now); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordLadderStep(42, "escalate", "", now); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordLadderStep(42, "none", "", now); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordLadderStep(42, "park", "stalled too long", now); err != nil {
		t.Fatal(err)
	}
	states, err = s.LadderStates()
	if err != nil || len(states) != 1 {
		t.Fatalf("states = %+v err=%v", states, err)
	}
	if states[0].ReBriefs != 2 || states[0].Escalations != 1 || !states[0].Parked || states[0].ParkReason != "stalled too long" {
		t.Fatalf("state after steps = %+v", states[0])
	}
	if err := s.ResetLadder(); err != nil {
		t.Fatal(err)
	}
	if states, _ := s.LadderStates(); len(states) != 0 {
		t.Fatalf("reset left states: %+v", states)
	}
}
