package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestActionPolicyAPI(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	task, err := m.CreateTask("policy api", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopTestServer(t, s, cancel)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	base := "/api/tasks/" + task.ID + "/action-policy"

	// Unauthenticated -> 401.
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, base, nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth status=%d", rec.Code)
	}

	do := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, base, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Default policy.
	rec = do(http.MethodGet, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got db.ActionPolicy
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.IsZero() {
		t.Fatalf("default = %+v", got)
	}

	// Invalid port -> 400.
	if rec := do(http.MethodPut, `{"forbid_delete_operations":true,"c2_host":"oob.example.com","c2_ports":[70000]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid port status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Unknown field rejected.
	if rec := do(http.MethodPut, `{"nope":true}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Valid PUT roundtrip.
	body := `{"forbid_delete_operations":true,"one_live_account_max":1,"avoid_paid_orders":true,"max_scan_duration_hours":3,"max_scan_cost_usd":25,"c2_host":"oob.example.com","c2_ports":[80,443],"allow_origin_probe":true}`
	rec = do(http.MethodPut, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = do(http.MethodGet, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET2 status=%d", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.ForbidDeleteOperations || got.OneLiveAccountMax != 1 || !got.AvoidPaidOrders || got.MaxScanDurationHours != 3 || got.MaxScanCostUSD != 25 || got.C2Host != "oob.example.com" || len(got.C2Ports) != 2 {
		t.Fatalf("roundtrip = %+v", got)
	}
	// Audit activity entry written.
	acts, _, err := task.Store.ActivityList(nil, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range acts {
		if a.Kind == "action_policy" && a.Tool == "action_policy" {
			found = true
		}
	}
	if !found {
		t.Fatalf("audit entry missing: %+v", acts)
	}
	// Unknown task -> 404.
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/999999999/action-policy", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing task status=%d", rec.Code)
	}
}

func TestActionPolicyBudgetHooks(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	task, err := m.CreateTask("policy budget", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopTestServer(t, s, cancel)
	e := s.engine

	// No policy: no caps, no deadline.
	if cap := e.usdCapForTask(task.ID); cap != 0 {
		t.Fatalf("default usd cap = %v", cap)
	}
	if e.policyDeadlineExceeded(task.ID) {
		t.Fatal("default deadline exceeded")
	}

	if err := task.Store.SetActionPolicy(db.ActionPolicy{MaxScanCostUSD: 12.5, MaxScanDurationHours: 2}, "test"); err != nil {
		t.Fatal(err)
	}
	if cap := e.usdCapForTask(task.ID); cap != 12.5 {
		t.Fatalf("policy usd cap = %v, want 12.5", cap)
	}
	// The policy-only ledger is created (forced) and carries the USD cap.
	l, err := e.budgetFor(task.ID)
	if err != nil || l == nil {
		t.Fatalf("budgetFor = %v, %v", l, err)
	}
	if st := l.State(); st.USDCap != 12.5 {
		t.Fatalf("ledger cap = %+v", st)
	}

	// Fake clock: start = task creation, deadline = start + 2h.
	origNow := policyNow
	defer func() { policyNow = origNow }()
	policyNow = func() time.Time { return time.Unix(task.CreatedAt, 0).Add(30 * time.Minute) }
	if e.policyDeadlineExceeded(task.ID) {
		t.Fatal("30m into 2h should not exceed")
	}
	policyNow = func() time.Time { return time.Unix(task.CreatedAt, 0).Add(2*time.Hour + time.Second) }
	if !e.policyDeadlineExceeded(task.ID) {
		t.Fatal("2h+1s should exceed")
	}
	e.refreshPolicyDeadline(task.ID, l)
	if st := l.State(); st.Plan || st.Dispatch || !st.DeadlineExceeded {
		t.Fatalf("state after deadline = %+v", st)
	}
	if !strings.Contains(l.State().Line(), "scan duration limit exceeded") {
		t.Fatalf("line = %q", l.State().Line())
	}
	// policy USD cap is the min of task budget and policy cap.
	m.mu.Lock()
	task.BudgetUSD = 5
	m.mu.Unlock()
	if cap := e.usdCapForTask(task.ID); cap != 5 {
		t.Fatalf("min(task budget, policy cap) = %v, want 5", cap)
	}
}
