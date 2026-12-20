package db

import (
	"strings"
	"testing"
	"time"
)

func wt(y int, m time.Month, d, h int) string {
	return time.Date(y, m, d, h, 0, 0, 0, time.UTC).Format(time.RFC3339)
}

func TestEvaluateWindows(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	auth := []TimeWindow{{Start: wt(2026, 12, 20, 9), End: wt(2026, 12, 20, 17)}}

	// Half-open: inside.
	if ok, reason, next, err := EvaluateWindows(auth, nil, now); err != nil || !ok || reason != "authorized" || next != nil {
		t.Fatalf("inside: %v %s %v %v", ok, reason, next, err)
	}
	// Exactly at the end boundary is outside (half-open [start,end)).
	end := time.Date(2026, 12, 20, 17, 0, 0, 0, time.UTC)
	if ok, _, _, _ := EvaluateWindows(auth, nil, end); ok {
		t.Fatal("end boundary must be outside the window")
	}
	// Before the window: refused with the next allowed instant.
	before := time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)
	ok, reason, next, err := EvaluateWindows(auth, nil, before)
	if err != nil || ok || reason != "outside_window" || next == nil || !next.Equal(time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)) {
		t.Fatalf("before: %v %s %v %v", ok, reason, next, err)
	}
	// No future boundary → no next.
	late := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	if ok, _, next, _ := EvaluateWindows(auth, nil, late); ok || next != nil {
		t.Fatalf("after last window: %v %v", ok, next)
	}

	// Blackout wins over authorized.
	black := []TimeWindow{{Start: wt(2026, 12, 20, 11), End: wt(2026, 12, 20, 13)}}
	ok, reason, next, _ = EvaluateWindows(auth, black, now)
	if ok || reason != "blackout" || next == nil || !next.Equal(time.Date(2026, 12, 20, 13, 0, 0, 0, time.UTC)) {
		t.Fatalf("blackout: %v %s %v", ok, reason, next)
	}
	// Empty authorized list = unrestricted; blackout only.
	if ok, _, _, _ := EvaluateWindows(nil, black, now.Add(3*time.Hour)); !ok {
		t.Fatal("blackout-only policy must allow outside the blackout")
	}
	if ok, _, _, _ := EvaluateWindows(nil, nil, now); !ok {
		t.Fatal("no windows = unrestricted")
	}
	// Offsets are honored: 09:00+02:00 is 07:00Z.
	off := []TimeWindow{{Start: "2026-12-20T09:00:00+02:00", End: "2026-12-20T17:00:00+02:00"}}
	if ok, _, _, _ := EvaluateWindows(off, nil, time.Date(2026, 12, 20, 6, 30, 0, 0, time.UTC)); ok {
		t.Fatal("offset not applied")
	}
}

func TestEvaluateWindowsFailsClosed(t *testing.T) {
	now := time.Now()
	bad := [][]TimeWindow{
		{{Start: "2026-12-20 09:00", End: wt(2026, 12, 20, 17)}},    // not RFC3339
		{{Start: "2026-12-20T09:00:00", End: wt(2026, 12, 20, 17)}}, // no offset
		{{Start: wt(2026, 12, 20, 17), End: wt(2026, 12, 20, 9)}},   // start after end
		{{Start: wt(2020, 1, 1, 0), End: wt(2021, 3, 1, 0)}},        // span > 366 days
	}
	for i, w := range bad {
		ok, reason, _, err := EvaluateWindows(w, nil, now)
		if err == nil || ok || reason != "invalid_policy" {
			t.Errorf("bad policy %d accepted: ok=%v reason=%s err=%v", i, ok, reason, err)
		}
	}
	p := ActionPolicy{AuthorizedWindows: bad[0]}
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "authorized_windows") {
		t.Errorf("Validate: %v", err)
	}
	if p := (ActionPolicy{BlackoutWindows: bad[2]}); p.Validate() == nil {
		t.Error("Validate accepted a reversed blackout window")
	}
	sum := ActionPolicy{AuthorizedWindows: []TimeWindow{{Start: "a", End: "b"}}}.Summary()
	if !strings.Contains(sum, "Authorized execution windows") {
		t.Fatalf("summary lacks window text: %q", sum)
	}
	if !strings.Contains(ActionPolicy{BlackoutWindows: []TimeWindow{{Start: "a", End: "b"}}}.Summary(), "Blackout windows") {
		t.Fatal("summary lacks blackout text")
	}
	if s := (ActionPolicy{}).Summary(); strings.Contains(s, "window") {
		t.Fatalf("zero policy summary mentions windows: %q", s)
	}
}

func TestTaskScheduleEventsAndWindowPause(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTask("roe window pause", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if _, _, _, err := d.GetTaskPauseState(task.ID); err != nil {
		t.Fatal(err)
	}
	// An operator pause is never converted into a window pause.
	if _, err := d.Exec(`UPDATE tasks SET paused=true, pause_cause=$2 WHERE id=$1`, task.ID, PauseCauseUser); err != nil {
		t.Fatal(err)
	}
	if ok, err := d.MarkTaskWindowPaused(task.ID, nil); err != nil || ok {
		t.Fatalf("operator pause overwritten: %v %v", ok, err)
	}
	if _, err := d.Exec(`UPDATE tasks SET paused=false WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	resume := time.Now().Add(time.Hour).UTC()
	ok, err := d.MarkTaskWindowPaused(task.ID, &resume)
	if err != nil || !ok {
		t.Fatalf("window pause: %v %v", ok, err)
	}
	paused, cause, at, err := d.GetTaskPauseState(task.ID)
	if err != nil || !paused || cause != PauseCauseRoETimeWindow || at == nil {
		t.Fatalf("pause state: %v %s %v %v", paused, cause, at, err)
	}
	due, err := d.ListDueWindowAutoResumes(time.Now().Add(2*time.Hour), 10)
	if err != nil || len(due) != 1 || due[0] != task.ID {
		t.Fatalf("due resumes: %v %v", due, err)
	}
	if err := d.InsertTaskScheduleEvent(task.ID, "auto_paused", "outside_window", &resume, map[string]any{"k": "v"}); err != nil {
		t.Fatal(err)
	}
	events, err := d.ListTaskScheduleEvents(task.ID, 10)
	if err != nil || len(events) != 1 || events[0].Event != "auto_paused" || events[0].ResumeAt == nil || events[0].TaskID != task.ID {
		t.Fatalf("events: %+v %v", events, err)
	}
	monitored, err := d.ListWindowMonitoredTaskIDs()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, id := range monitored {
		if id == task.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("window-paused task not monitored")
	}
	if err := d.ClearTaskAutoResumeMetadata(task.ID); err != nil {
		t.Fatal(err)
	}
	if _, cause, at, _ := d.GetTaskPauseState(task.ID); cause != "" || at != nil {
		t.Fatalf("metadata not cleared: %s %v", cause, at)
	}
	if _, err := d.Exec(`INSERT INTO task_schedule_events(task_id,event) VALUES ($1,'bogus')`, task.ID); err == nil {
		t.Fatal("unknown schedule event accepted")
	}
}
