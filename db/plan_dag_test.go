package db

import (
	"errors"
	"testing"
)

func dagFixture(t *testing.T) (*DB, *ExplorationStore, int64) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("plan dag", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(task.ID) })
	return d, d.Exploration(task.ExplorationID), task.ID
}

func TestPlanDAGDependencyLifecycle(t *testing.T) {
	_, s, _ := dagFixture(t)
	root, _ := s.ListByKind(KindFact, 1)
	fact, err := s.AddNode(KindFact, map[string]any{"summary": "credential found"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	unconfirmed, err := s.AddNode(KindFact, map[string]any{"summary": "admin session"}, 0, "dismissed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = root

	// Dependent intent is created blocked until the required fact is confirmed.
	step1, code, err := s.AddIntentWithDeps(map[string]any{"summary": "use credential"}, 5, nil, "planner",
		PlanDeps{RequiredFactIDs: []int64{fact}})
	if err != nil || code != "" {
		t.Fatalf("step1: %d %q %v", step1, code, err)
	}
	step2, code, err := s.AddIntentWithDeps(map[string]any{"summary": "escalate"}, 5, nil, "planner",
		PlanDeps{RequiredFactIDs: []int64{unconfirmed}, DependsOnIntentIDs: []int64{step1}})
	if err != nil || code != BlockedCodeDependencyUnconfirmed {
		t.Fatalf("step2: %d %q %v", step2, code, err)
	}
	n, _ := s.GetNode(step2)
	if n.State != "blocked" || n.BlockedCode != BlockedCodeDependencyUnconfirmed || n.BlockedReason == "" {
		t.Fatalf("step2 node: %s %q %q", n.State, n.BlockedCode, n.BlockedReason)
	}
	step3, _, err := s.AddIntentWithDeps(map[string]any{"summary": "exfiltrate"}, 5, nil, "planner",
		PlanDeps{DependsOnIntentIDs: []int64{step2}})
	if err != nil {
		t.Fatal(err)
	}
	var cnt int
	if err := s.db.QueryRow(`SELECT count(*) FROM exploration_edges WHERE exploration_id=$1 AND rel='requires'`, s.expID).Scan(&cnt); err != nil || cnt != 4 {
		t.Fatalf("requires edges: %d %v", cnt, err)
	}

	// Cycles and bad references are refused without writing.
	leaf, _, err := s.AddIntentWithDeps(map[string]any{"summary": "leaf"}, 5, nil, "planner", PlanDeps{DependsOnIntentIDs: []int64{step3}})
	if err != nil || leaf == 0 {
		t.Fatalf("leaf: %v", err)
	}
	if _, _, err := s.AddIntentWithDeps(map[string]any{"summary": "loop"}, 5, nil, "planner", PlanDeps{DependsOnIntentIDs: []int64{999999}}); err == nil {
		t.Fatal("unknown dependency accepted")
	}
	if _, _, err := s.AddIntentWithDeps(map[string]any{"summary": "loop"}, 5, nil, "planner", PlanDeps{RequiredFactIDs: []int64{step1}}); err == nil {
		t.Fatal("intent accepted as required fact")
	}
	// Adding a dependency to an existing intent is where a cycle can close.
	if err := s.Require(step1, step3); !errors.Is(err, ErrPlanCycle) {
		t.Fatalf("cycle not refused: %v", err)
	}
	if err := s.Require(step1, step1); !errors.Is(err, ErrPlanCycle) {
		t.Fatalf("self dependency not refused: %v", err)
	}
	if err := s.Require(step1, 999999); err == nil {
		t.Fatal("unknown dependency accepted")
	}
	var cnt2 int
	if err := s.db.QueryRow(`SELECT count(*) FROM exploration_edges WHERE exploration_id=$1 AND rel='requires'`, s.expID).Scan(&cnt2); err != nil || cnt != 4 {
		t.Fatalf("requires edges: %d %v (a refused dependency must not write)", cnt2, err)
	}

	// Confirming the fact reopens only the dependency-blocked intent.
	if n, _ := s.GetNode(step1); n.State != "open" {
		t.Fatalf("step1 state %s", n.State)
	}
	if _, err := s.db.Exec(`UPDATE exploration_nodes SET state='done' WHERE id=$1`, step1); err != nil {
		t.Fatal(err)
	}
	if reopened, err := s.ConfirmFact(unconfirmed); err != nil || reopened != 1 {
		t.Fatalf("reopen: %d %v", reopened, err)
	}
	if n, _ := s.GetNode(step2); n.State != "open" || n.BlockedCode != "" {
		t.Fatalf("step2 after confirm: %s %q", n.State, n.BlockedCode)
	}

	// Revoking the fact blocks the whole downstream chain, running first.
	if _, err := s.db.Exec(`UPDATE exploration_nodes SET state='running', owner='w' WHERE id=$1`, step3); err != nil {
		t.Fatal(err)
	}
	blocked, err := s.RevokeFact(unconfirmed, "operator revoked: evidence was a false positive")
	if err != nil {
		t.Fatal(err)
	}
	// running first, then the rest in traversal order (step2, leaf); the finished step1 is untouched.
	if len(blocked) != 3 || blocked[0] != step3 || blocked[1] != step2 || blocked[2] != leaf {
		t.Fatalf("blocked order %v, want [%d %d %d]", blocked, step3, step2, leaf)
	}
	for _, id := range blocked {
		n, _ := s.GetNode(id)
		if n.State != "blocked" || n.BlockedCode != BlockedCodeDependencyRevoked || n.BlockedReason == "" {
			t.Fatalf("node %d: %s %q", id, n.State, n.BlockedCode)
		}
	}
	if n, _ := s.GetNode(unconfirmed); n.State != "dismissed" {
		t.Fatalf("fact state %s", n.State)
	}
	if n, _ := s.GetNode(step1); n.State != "done" {
		t.Fatalf("finished upstream intent changed to %s", n.State)
	}

	// An operator block is never reopened by a re-confirmation.
	if _, err := s.db.Exec(`UPDATE exploration_nodes SET blocked_reason='operator hold', blocked_code='' WHERE id=$1`, step2); err != nil {
		t.Fatal(err)
	}
	if reopened, err := s.ConfirmFact(unconfirmed); err != nil || reopened != 0 {
		t.Fatalf("operator block reopened: %d %v", reopened, err)
	}
	if n, _ := s.GetNode(step2); n.State != "blocked" || n.BlockedReason != "operator hold" {
		t.Fatalf("operator block changed: %s %q", n.State, n.BlockedReason)
	}
}

func TestPlanRevisionOptimisticCheck(t *testing.T) {
	_, s, _ := dagFixture(t)
	rev, err := s.PlanRevision()
	if err != nil {
		t.Fatal(err)
	}
	expected := rev
	id, _, err := s.AddIntentWithDeps(map[string]any{"summary": "first"}, 5, nil, "planner", PlanDeps{ExpectedPlanRevision: &expected})
	if err != nil || id == 0 {
		t.Fatalf("first: %v", err)
	}
	if after, _ := s.PlanRevision(); after != rev+1 {
		t.Fatalf("revision %d, want %d", after, rev+1)
	}
	if _, _, err := s.AddIntentWithDeps(map[string]any{"summary": "stale"}, 5, nil, "planner", PlanDeps{ExpectedPlanRevision: &expected}); !errors.Is(err, ErrPlanRevisionConflict) {
		t.Fatalf("stale write accepted: %v", err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND payload->>'summary'='stale'`, s.expID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("stale intent written: %d %v", n, err)
	}
	if _, err := s.RevokeFact(999999, "x"); err == nil {
		t.Fatal("revoking an unknown fact succeeded")
	}
}
