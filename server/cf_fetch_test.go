package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

func TestCFSolverURLValidation(t *testing.T) {
	ok := []string{
		"",
		"http://flaresolverr:8191",
		"http://127.0.0.1:8191",
		"https://10.1.2.3:8191",
		"http://[::1]:8191",
		"http://host.docker.internal:8191",
		"http://solver.internal:8191",
	}
	for _, raw := range ok {
		if err := ValidateCFSolverURL(raw); err != nil {
			t.Errorf("ValidateCFSolverURL(%q) = %v, want nil", raw, err)
		}
	}
	bad := []string{
		"ftp://127.0.0.1:8191",
		"http://user:pass@127.0.0.1:8191",
		"http://8.8.8.8:8191",
		"https://solver.example.com:8191",
		"not a url",
	}
	for _, raw := range bad {
		if err := ValidateCFSolverURL(raw); err == nil {
			t.Errorf("ValidateCFSolverURL(%q) = nil, want error", raw)
		}
	}
	t.Setenv("ARTEX_CF_SOLVER_ALLOW_HOSTS", "solver.example.com")
	if err := ValidateCFSolverURL("https://solver.example.com:8191"); err != nil {
		t.Errorf("allowlisted host rejected: %v", err)
	}
}

func newCFTestServer(t *testing.T) (*Server, string) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	t.Cleanup(func() { stopTestServer(t, s, cancel) })
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return s, token
}

func TestCFSettingsAPI(t *testing.T) {
	s, token := newCFTestServer(t)
	do := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec
	}
	// The setting lives in the shared test database; start from the documented
	// default regardless of what an earlier (possibly interrupted) run left.
	if _, err := s.m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingCF); err != nil {
		t.Fatal(err)
	}
	// Default: disabled, unset.
	rec := do(http.MethodGet, "/api/settings/cf", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"enabled":false`) {
		t.Fatalf("default GET status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Public host rejected.
	rec = do(http.MethodPut, "/api/settings/cf", `{"enabled":true,"solver_url":"https://evil.example.com:8191"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("public solver URL status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Enabled without URL rejected.
	rec = do(http.MethodPut, "/api/settings/cf", `{"enabled":true,"solver_url":""}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("enabled w/o url status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Valid PUT roundtrip.
	rec = do(http.MethodPut, "/api/settings/cf", `{"enabled":true,"solver_url":"http://127.0.0.1:8191","user_agent":"CustomUA/1"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = do(http.MethodGet, "/api/settings/cf", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"enabled":true`) || !strings.Contains(rec.Body.String(), `"solver_configured":true`) {
		t.Fatalf("GET after PUT status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Test endpoint: solver healthy.
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" || r.URL.Path == "/" {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("ok"))
			return
		}
		w.WriteHeader(404)
	}))
	defer fake.Close()
	rec = do(http.MethodPut, "/api/settings/cf", `{"enabled":true,"solver_url":"`+fake.URL+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT fake solver status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = do(http.MethodPost, "/api/settings/cf/test", "{}")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("test endpoint status=%d body=%s", rec.Code, rec.Body.String())
	}
}

type cfTarget struct {
	srv       *httptest.Server
	hits      atomic.Int32
	mu        sync.Mutex
	sawCookie string
	sawUA     string
	block     bool
}

func newCFTarget(t *testing.T) *cfTarget {
	t.Helper()
	ct := &cfTarget{}
	ct.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ct.hits.Add(1)
		ct.mu.Lock()
		ct.sawCookie = r.Header.Get("Cookie")
		ct.sawUA = r.Header.Get("User-Agent")
		block := ct.block
		ct.mu.Unlock()
		if strings.Contains(ct.sawCookie, "cf_clearance=tok123") || !block {
			w.Header().Set("Server", "cloudflare")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("hello from target"))
			return
		}
		w.Header().Set("Server", "cloudflare")
		w.Header().Set("cf-mitigated", "challenge")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("<html><title>Just a moment...</title>challenge-platform</html>"))
	}))
	t.Cleanup(ct.srv.Close)
	return ct
}

type cfSolver struct {
	srv     *httptest.Server
	calls   atomic.Int32
	fail    atomic.Bool
	mu      sync.Mutex
	lastURL string
}

func newCFSolver(t *testing.T) *cfSolver {
	t.Helper()
	cs := &cfSolver{}
	cs.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(200)
			return
		}
		cs.calls.Add(1)
		if cs.fail.Load() {
			w.WriteHeader(500)
			_, _ = w.Write([]byte("solver error"))
			return
		}
		var req struct {
			Cmd string `json:"cmd"`
			URL string `json:"url"`
		}
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &req)
		if req.Cmd != "request.get" {
			w.WriteHeader(400)
			return
		}
		cs.mu.Lock()
		cs.lastURL = req.URL
		cs.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","message":"ok","solution":{"url":"` + req.URL + `","status":200,"userAgent":"SolverUA/1.0","cookies":[{"name":"cf_clearance","value":"tok123","domain":"127.0.0.1"}]}}`))
	}))
	t.Cleanup(cs.srv.Close)
	return cs
}

func (s *Server) cfTestEnable(t *testing.T, solverURL string, enabled bool) {
	t.Helper()
	raw, _ := json.Marshal(cfConfigValue{Enabled: enabled, SolverURL: solverURL})
	old, had, _ := s.m.pg.GetSetting(settingCF)
	if err := s.m.pg.SetSetting(settingCF, string(raw)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			_ = s.m.pg.SetSetting(settingCF, old)
		} else {
			_ = s.m.pg.SetSetting(settingCF, `{}`)
		}
	})
}

func cfTestCtx(taskID int64) context.Context {
	ctx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{
		TaskID:  "1",
		Enabled: func() bool { return false },
	})
	if taskID > 0 {
		ctx = agent.WithRunInfo(ctx, agent.RunInfo{TaskID: taskID})
	}
	return ctx
}

func runCFFetch(t *testing.T, s *Server, ctx context.Context, url string) cfFetchOutput {
	t.Helper()
	req, _ := json.Marshal(map[string]any{"url": url})
	res, err := s.cfFetchRun(ctx, req)
	if err != nil {
		t.Fatalf("cfFetchRun error: %v", err)
	}
	if res.IsError {
		t.Fatalf("cfFetchRun tool error: %s", res.Flatten())
	}
	var out cfFetchOutput
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode output %q: %v", res.Flatten(), err)
	}
	return out
}

func TestCFFetchPlainPassthroughNoSolver(t *testing.T) {
	s, _ := newCFTestServer(t)
	target := newCFTarget(t)
	solver := newCFSolver(t)
	s.cfTestEnable(t, solver.srv.URL, true)

	out := runCFFetch(t, s, cfTestCtx(0), target.srv.URL+"/")
	if out.Status != 200 || out.CFBypass || out.Challenge {
		t.Fatalf("plain output = %+v", out)
	}
	if !strings.Contains(out.Body, "hello from target") {
		t.Fatalf("body = %q", out.Body)
	}
	if solver.calls.Load() != 0 {
		t.Fatalf("solver calls = %d, want 0", solver.calls.Load())
	}
	if target.hits.Load() != 1 {
		t.Fatalf("target hits = %d, want 1", target.hits.Load())
	}
}

func TestCFFetchChallengeSolvesOnceAndRetries(t *testing.T) {
	s, _ := newCFTestServer(t)
	target := newCFTarget(t)
	target.block = true
	solver := newCFSolver(t)
	s.cfTestEnable(t, solver.srv.URL, true)

	out := runCFFetch(t, s, cfTestCtx(0), target.srv.URL+"/app")
	if !out.CFBypass || out.SolverStatus != "ok" {
		t.Fatalf("challenge output = %+v", out)
	}
	if out.Status != 200 || out.Challenge {
		t.Fatalf("after bypass: status=%d challenge=%v note=%q", out.Status, out.Challenge, out.Note)
	}
	if !strings.Contains(out.Body, "hello from target") {
		t.Fatalf("body = %q", out.Body)
	}
	if solver.calls.Load() != 1 {
		t.Fatalf("solver calls = %d, want 1", solver.calls.Load())
	}
	if target.hits.Load() != 2 {
		t.Fatalf("target hits = %d, want 2", target.hits.Load())
	}
	target.mu.Lock()
	cookie, ua := target.sawCookie, target.sawUA
	target.mu.Unlock()
	if !strings.Contains(cookie, "cf_clearance=tok123") || ua != "SolverUA/1.0" {
		t.Fatalf("retry headers cookie=%q ua=%q", cookie, ua)
	}
	if out.SolverUserAgent != "SolverUA/1.0" {
		t.Fatalf("solver_user_agent = %q", out.SolverUserAgent)
	}
	// A second fetch to the same host reuses the persisted jar and does not solve again.
	out2 := runCFFetch(t, s, cfTestCtx(0), target.srv.URL+"/app2")
	if out2.Status != 200 || out2.CFBypass || solver.calls.Load() != 1 {
		t.Fatalf("second fetch out=%+v solver calls=%d", out2, solver.calls.Load())
	}
}

func TestCFFetchRetryStillChallengeNoLoop(t *testing.T) {
	s, _ := newCFTestServer(t)
	var hits atomic.Int32
	blocked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Server", "cloudflare")
		w.Header().Set("cf-mitigated", "challenge")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("Just a moment..."))
	}))
	defer blocked.Close()
	solver := newCFSolver(t)
	s.cfTestEnable(t, solver.srv.URL, true)

	out := runCFFetch(t, s, cfTestCtx(0), blocked.URL)
	if !out.CFBypass || !out.Challenge || out.Status != 503 {
		t.Fatalf("output = %+v", out)
	}
	if !strings.Contains(out.Note, "not retried again") {
		t.Fatalf("note = %q", out.Note)
	}
	if hits.Load() != 2 || solver.calls.Load() != 1 {
		t.Fatalf("hits=%d solver calls=%d", hits.Load(), solver.calls.Load())
	}
}

func TestCFFetchSolverDownDegradesToPlain(t *testing.T) {
	s, _ := newCFTestServer(t)
	target := newCFTarget(t)
	target.block = true
	solver := newCFSolver(t)
	solver.fail.Store(true)
	s.cfTestEnable(t, solver.srv.URL, true)

	out := runCFFetch(t, s, cfTestCtx(0), target.srv.URL+"/")
	if out.CFBypass || out.Status != 403 || !out.Challenge {
		t.Fatalf("output = %+v", out)
	}
	if !strings.Contains(out.Note, "solver failed") {
		t.Fatalf("note = %q", out.Note)
	}
	// A failed solve does not consume the per-host solve budget.
	solver.fail.Store(false)
	out2 := runCFFetch(t, s, cfTestCtx(0), target.srv.URL+"/")
	if !out2.CFBypass || out2.Status != 200 {
		t.Fatalf("retry after solver recovery = %+v", out2)
	}
}

func TestCFFetchBypassNotAllowed(t *testing.T) {
	s, _ := newCFTestServer(t)
	target := newCFTarget(t)
	target.block = true
	solver := newCFSolver(t)
	s.cfTestEnable(t, solver.srv.URL, false)

	out := runCFFetch(t, s, cfTestCtx(0), target.srv.URL+"/")
	if out.CFBypass || out.Status != 403 || !out.Challenge {
		t.Fatalf("output = %+v", out)
	}
	if !strings.Contains(out.Note, "bypass not allowed") {
		t.Fatalf("note = %q", out.Note)
	}
	if solver.calls.Load() != 0 {
		t.Fatalf("solver calls = %d, want 0", solver.calls.Load())
	}
}

func TestCFReserveSolveCaps(t *testing.T) {
	s, _ := newCFTestServer(t)
	key, ok, why := s.cfReserveSolve("55", "one.example")
	if !ok {
		t.Fatalf("first reserve refused: %s", why)
	}
	s.cfReleaseSolve("55", key, true)
	// Same host within 5 minutes refused, even for another task.
	if _, ok, why := s.cfReserveSolve("56", "one.example"); ok || !strings.Contains(why, "5 minutes") {
		t.Fatalf("same host reserve = ok=%v why=%q", ok, why)
	}
	// Other host on the same task allowed.
	if _, ok, _ := s.cfReserveSolve("55", "two.example"); !ok {
		t.Fatal("second host refused")
	}
	// Task cap of 10.
	s2, _ := newCFTestServer(t)
	for i := 0; i < cfMaxSolvesPerTask; i++ {
		host := "h" + string(rune('a'+i)) + ".example"
		k, ok, why := s2.cfReserveSolve("77", host)
		if !ok {
			t.Fatalf("reserve %d refused: %s", i, why)
		}
		s2.cfReleaseSolve("77", k, true)
	}
	if _, ok, why := s2.cfReserveSolve("77", "overflow.example"); ok || !strings.Contains(why, "cap reached") {
		t.Fatalf("11th reserve = ok=%v why=%q", ok, why)
	}
	// The per-host interval is 5 minutes.
	if cfHostSolveInterval != 5*time.Minute || cfMaxSolvesPerTask != 10 {
		t.Fatalf("caps changed: interval=%v max=%d", cfHostSolveInterval, cfMaxSolvesPerTask)
	}
}

func TestCFFetchScopeRefusalHonored(t *testing.T) {
	s, _ := newCFTestServer(t)
	target := newCFTarget(t)
	// A target gate that is ON but has no interceptor fails closed.
	ctx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{
		TaskID:  "1",
		Enabled: func() bool { return true },
	})
	req, _ := json.Marshal(map[string]any{"url": target.srv.URL + "/"})
	res, err := s.cfFetchRun(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || target.hits.Load() != 0 {
		t.Fatalf("scope refusal: isError=%v hits=%d text=%s", res.IsError, target.hits.Load(), res.Flatten())
	}
}
