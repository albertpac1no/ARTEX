package agent

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestEscalationLadderBlock(t *testing.T) {
	_, s, _ := impactFixture(t)
	p := &Planner{}
	ctx := context.Background()

	// Off by default.
	t.Setenv("ARTEX_ESCALATION_LADDER", "")
	if got := p.escalationLadderBlock(ctx, s, nil); got != "" {
		t.Fatalf("disabled ladder emitted: %q", got)
	}
	if err := s.SetLadderSettings(db.LadderSettings{Enabled: true, EscalationProfileIDs: []int{11, 15}}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	oldNow := ladderNow
	t.Cleanup(func() { ladderNow = oldNow })
	ladderNow = func() time.Time { return now }

	// First round: tracker created, below threshold -> no directive.
	if got := p.escalationLadderBlock(ctx, s, nil); got != "" {
		t.Fatalf("below threshold emitted: %q", got)
	}
	states, err := s.LadderStates()
	if err != nil || len(states) != 1 || states[0].ReBriefs != 0 || states[0].Escalations != 0 {
		t.Fatalf("initial states = %+v err=%v", states, err)
	}
	// At 16m: re-brief.
	now = now.Add(16 * time.Minute)
	got := p.escalationLadderBlock(ctx, s, nil)
	if !strings.Contains(got, "RE-BRIEF") || !strings.Contains(got, "Keep fixture goal open") || !strings.Contains(got, "rung 1/2") {
		t.Fatalf("re-brief block = %q", got)
	}
	// At 31m (elapsed 31): escalate with profile hint.
	now = now.Add(15 * time.Minute)
	var activities []db.Activity
	got = p.escalationLadderBlock(ctx, s, func(a db.Activity) { activities = append(activities, a) })
	if !strings.Contains(got, "ESCALATE") || !strings.Contains(got, "escalation 1/1") || !strings.Contains(got, "[11, 15]") {
		t.Fatalf("escalate block = %q", got)
	}
	// Next round still ~31m: escalations exhausted -> park (abandon + activity).
	got = p.escalationLadderBlock(ctx, s, func(a db.Activity) { activities = append(activities, a) })
	if !strings.Contains(got, "PARKED") || !strings.Contains(got, "escalation ladder stop-loss") {
		t.Fatalf("park block = %q", got)
	}
	if len(activities) != 1 || !strings.Contains(activities[0].Summary, "parked") || activities[0].NodeID == nil {
		t.Fatalf("park activity = %+v", activities)
	}
	states, _ = s.LadderStates()
	if len(states) != 1 || !states[0].Parked || states[0].ReBriefs != 1 || states[0].Escalations != 1 || states[0].ParkReason == "" {
		t.Fatalf("parked states = %+v", states)
	}
	goals, _ := s.PlanningGoalsContext(ctx, 10)
	if len(goals) == 0 || goals[0].State != "abandoned" {
		t.Fatalf("goal not abandoned: %+v", goals)
	}
	// No more open goals -> no directive.
	if got := p.escalationLadderBlock(ctx, s, nil); got != "" {
		t.Fatalf("parked goal re-emitted: %q", got)
	}
	// Reset clears the trackers.
	if err := s.ResetLadder(); err != nil {
		t.Fatal(err)
	}
	if states, _ := s.LadderStates(); len(states) != 0 {
		t.Fatalf("states after reset = %+v", states)
	}
}

func TestEscalationLadderEnvEnablesAndTaskThresholds(t *testing.T) {
	_, s, _ := impactFixture(t)
	p := &Planner{}
	ctx := context.Background()
	t.Setenv("ARTEX_ESCALATION_LADDER", "off")
	if err := s.SetLadderSettings(db.LadderSettings{Enabled: false, Thresholds: "1m:rebrief,2m:escalate,3m:park"}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	oldNow := ladderNow
	t.Cleanup(func() { ladderNow = oldNow })
	ladderNow = func() time.Time { return now }
	if got := p.escalationLadderBlock(ctx, s, nil); got != "" {
		t.Fatalf("disabled with env off emitted %q", got)
	}
	// Env spec turns it on and task thresholds override the timings. The first
	// enabled round starts the per-goal clock; the next round 90 seconds later
	// hits the 1m re-brief rung (elapsed 1.5m) (env alone would wait 10m).
	t.Setenv("ARTEX_ESCALATION_LADDER", "10m:rebrief,20m:escalate,30m:park")
	if got := p.escalationLadderBlock(ctx, s, nil); got != "" {
		t.Fatalf("first enabled round should only start the clock: %q", got)
	}
	now = now.Add(90 * time.Second)
	got := p.escalationLadderBlock(ctx, s, nil)
	if !strings.Contains(got, "RE-BRIEF") || !strings.Contains(got, "re-brief=1m") {
		t.Fatalf("task thresholds not applied: %q", got)
	}
}
