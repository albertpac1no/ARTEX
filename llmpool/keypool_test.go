package llmpool

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestKeyPoolCooldownAndRotation(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	p := NewKeyPool([]PoolKey{{Label: "a", APIKey: "k1"}, {Label: "b", APIKey: "k2"}})
	if p.Len() != 2 || p.ActiveIndex(now) != 0 {
		t.Fatalf("initial active = %d", p.ActiveIndex(now))
	}
	next, rotated := p.ReportFailure(0, now, "429 rate limit")
	if !rotated || next != 1 || p.ActiveIndex(now.Add(time.Second)) != 1 {
		t.Fatalf("rotation: next=%d rotated=%v active=%d", next, rotated, p.ActiveIndex(now.Add(time.Second)))
	}
	// Key 0 stays benched for 5 minutes.
	if p.ActiveIndex(now.Add(4*time.Minute)) != 1 {
		t.Fatal("benched key came back too early")
	}
	// After the cooldown, key 0 is usable again (active key 1 still healthy).
	p.SaveActiveForTest(0)
	if p.ActiveIndex(now.Add(5*time.Minute)) != 0 {
		t.Fatal("key not unbenched after cooldown")
	}
	p.ReportSuccess(1)
	if p.Key().APIKey != "k2" {
		t.Fatalf("success did not set active: %+v", p.Key())
	}
}

func (p *KeyPool) SaveActiveForTest(i int) { p.active = i }

func TestKeyPoolStormGuard(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	keys := make([]PoolKey, 10)
	for i := range keys {
		keys[i] = PoolKey{APIKey: "k"}
	}
	p := NewKeyPool(keys)
	rotations := 0
	active := 0
	for i := 0; i < 10; i++ {
		next, rotated := p.ReportFailure(active, now.Add(time.Duration(i)*time.Second), "429")
		if rotated {
			rotations++
			active = next
		}
	}
	if rotations != MaxRotationsPerHour {
		t.Fatalf("rotations = %d, want %d (storm guard)", rotations, MaxRotationsPerHour)
	}
	// After an hour the guard window drains and rotation is allowed again.
	next, rotated := p.ReportFailure(active, now.Add(61*time.Minute), "429")
	if !rotated || next == active {
		t.Fatalf("rotation after window: next=%d active=%d rotated=%v", next, active, rotated)
	}
	if len(keys) != 10 || keys[0].APIKey != "k" {
		t.Fatal("input keys mutated")
	}
}

func TestKeyPoolSingleKeyNeverRotates(t *testing.T) {
	p := NewKeyPool([]PoolKey{{APIKey: "only"}})
	if next, rotated := p.ReportFailure(0, time.Now(), "401"); rotated || next != 0 {
		t.Fatalf("next=%d rotated=%v", next, rotated)
	}
}

func TestIsKeyLevelFailure(t *testing.T) {
	yes := []string{"HTTP 429 Too Many Requests", "402 Payment Required", "insufficient_quota", "invalid api key", "rate_limit_error", "You exceeded your current quota", "401 Unauthorized", "credit balance is too low"}
	no := []string{"", "context length exceeded", "500 internal server error", "invalid json body", "tool_use id mismatch"}
	for _, m := range yes {
		if !IsKeyLevelFailure(m) {
			t.Errorf("want key-level: %q", m)
		}
	}
	for _, m := range no {
		if IsKeyLevelFailure(m) {
			t.Errorf("want not key-level: %q", m)
		}
	}
}

func TestReadSpendingLiteLLMShape(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk-admin" {
			w.WriteHeader(401)
			return
		}
		_, _ = w.Write([]byte(`{"key":"sk-...","info":{"spend":12.5,"max_budget":100,"spend_logs":[]}}`))
	}))
	defer srv.Close()
	res, err := ReadSpending(context.Background(), srv.Client(), srv.URL+"/key/info", map[string]string{"Authorization": "Bearer sk-admin"}, "info.spend", "info.max_budget", "usd")
	if err != nil {
		t.Fatalf("ReadSpending: %v", err)
	}
	if res.Value != 12.5 || res.Limit == nil || *res.Limit != 100 {
		t.Fatalf("result = %+v", res)
	}
	if _, err := ReadSpending(context.Background(), srv.Client(), srv.URL+"/key/info", nil, "info.spend", "", "usd"); err == nil {
		t.Fatal("want HTTP 401 error")
	}
}

func TestReadPathAndReconcile(t *testing.T) {
	data := map[string]any{"spend": map[string]any{"usd": "3.25"}, "items": []any{map[string]any{"v": 4}}}
	if v, ok := ReadPath(data, "spend.usd"); !ok || v != 3.25 {
		t.Fatalf("spend.usd = %v %v", v, ok)
	}
	if v, ok := ReadPath(data, "items.0.v"); !ok || v != 4 {
		t.Fatalf("items.0.v = %v %v", v, ok)
	}
	if _, ok := ReadPath(data, "missing"); ok {
		t.Fatal("missing path matched")
	}
	if got := ReconcileCost(10, nil, false); got != 10 {
		t.Fatalf("no oracle = %v", got)
	}
	if got := ReconcileCost(10, &OracleResult{Value: 12}, true); got != 12 {
		t.Fatalf("oracle wins = %v", got)
	}
	// Gateway reporting 0 (monotonic ledger behind) keeps the local estimate.
	if got := ReconcileCost(10, &OracleResult{Value: 0}, true); got != 10 {
		t.Fatalf("zero oracle = %v", got)
	}
}
