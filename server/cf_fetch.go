package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

// Cloudflare bypass caps (Cerberos cf-curl discipline): one solve per host per
// 5 minutes, at most 10 solves per task.
const (
	cfHostSolveInterval = 5 * time.Minute
	cfMaxSolvesPerTask  = 10
	cfMaxBodyBytes      = 512 << 10
)

// cfJar stores the solver-provided UA and clearance cookies for one host.
type cfJar struct {
	UserAgent string           `json:"user_agent,omitempty"`
	Cookies   []cfSolverCookie `json:"cookies,omitempty"`
	SavedAt   time.Time        `json:"saved_at"`
}

func (j cfJar) cookieHeader() string {
	var parts []string
	for _, c := range j.Cookies {
		if c.Name != "" {
			parts = append(parts, c.Name+"="+c.Value)
		}
	}
	return strings.Join(parts, "; ")
}

// cfFetchTool is the opt-in Cloudflare-aware fetch host tool. Plain requests
// run through the ARTEX egress governor and the target gate (like WebFetch);
// when a challenge is detected and bypass is allowed (task action policy
// allow_cf_bypass or global cf_bypass_enabled), the request is solved once
// through the configured solver, the UA+cf_clearance are persisted per host,
// and the original request is retried ONCE.
func (s *Server) cfFetchTool() actool.CoreTool {
	return wrTool("cf_fetch",
		"Fetch an in-scope URL with optional Cloudflare challenge handling. method GET|HEAD|POST|PUT|PATCH; headers and body are optional; timeout_seconds default 30 max 120. A plain 2xx is returned as-is (no solver call). On a Cloudflare challenge (403/503 with cf-mitigated: challenge or Cloudflare challenge body) and when bypass is allowed (task action policy allow_cf_bypass=true or the global cf_bypass_enabled setting), the platform solves once via the configured FlareSolverr-compatible solver, persists the solver UA + cf_clearance cookie per host, and retries ONCE; cf_bypass=true, solver_status and the solver UA are reported. Off by default; caps: one solve per host per 5 minutes and 10 solves per task. Without bypass allowed the plain response (status, body) is returned with a note. Non-2xx and fetch errors are never presented as proof of a finding by themselves.",
		objSchema(map[string]any{
			"url":             strParam("Absolute http(s) URL to fetch."),
			"method":          map[string]any{"type": "string", "enum": []string{"GET", "HEAD", "POST", "PUT", "PATCH"}, "description": "HTTP method, default GET."},
			"headers":         map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "Optional request headers (object of string values)."},
			"body":            strParam("Optional request body (string)."),
			"timeout_seconds": map[string]any{"type": "integer", "description": "Request timeout in seconds, default 30, max 120."},
		}, "url"), s.cfFetchRun)
}

type cfFetchInput struct {
	URL     string            `json:"url"`
	Method  string            `json:"method"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
	Timeout int               `json:"timeout_seconds"`
}

type cfFetchOutput struct {
	URL             string              `json:"url"`
	Method          string              `json:"method"`
	Status          int                 `json:"status"`
	Headers         map[string][]string `json:"headers,omitempty"`
	Body            string              `json:"body"`
	Truncated       bool                `json:"truncated,omitempty"`
	Challenge       bool                `json:"challenge,omitempty"`
	CFBypass        bool                `json:"cf_bypass"`
	SolverStatus    string              `json:"solver_status,omitempty"`
	SolverUserAgent string              `json:"solver_user_agent,omitempty"`
	Note            string              `json:"note,omitempty"`
	ElapsedMS       int64               `json:"elapsed_ms"`
}

func (s *Server) cfFetchRun(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
	var in cfFetchInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return actool.Errorf("invalid cf_fetch input: " + err.Error()), nil
	}
	rawURL := strings.TrimSpace(in.URL)
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return actool.Errorf("cf_fetch: url must be an absolute http(s) URL"), nil
	}
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if method == "" {
		method = http.MethodGet
	}
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch:
	default:
		return actool.Errorf("cf_fetch: method must be GET, HEAD, POST, PUT or PATCH"), nil
	}
	timeout := in.Timeout
	if timeout <= 0 {
		timeout = 30
	}
	if timeout > 120 {
		timeout = 120
	}
	// Target gate: the rendered URL must pass the task's target gate (if on),
	// exactly like the http custom tool.
	if res := intercept.GateRenderedURL(ctx, "cf_fetch", rawURL); res.Code != "" {
		return actool.Errorf(guard.TargetBlockMessage(res)), nil
	}

	start := time.Now()
	client := s.cfHTTPClient()
	do := func(jar *cfJar) (*http.Response, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, method, rawURL, strings.NewReader(in.Body))
		if err != nil {
			return nil, nil, err
		}
		for k, v := range in.Headers {
			if strings.EqualFold(k, "Cookie") {
				continue
			}
			req.Header.Set(k, v)
		}
		if jar != nil {
			if jar.UserAgent != "" && req.Header.Get("User-Agent") == "" {
				req.Header.Set("User-Agent", jar.UserAgent)
			}
			if ck := jar.cookieHeader(); ck != "" {
				existing := req.Header.Get("Cookie")
				if existing != "" {
					req.Header.Set("Cookie", existing+"; "+ck)
				} else {
					req.Header.Set("Cookie", ck)
				}
			}
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, nil, err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, cfMaxBodyBytes+1))
		resp.Body.Close()
		return resp, body, nil
	}

	var jar *cfJar
	if j := s.cfJarFor(u.Hostname()); j != nil {
		jar = j
	}
	// A persisted clearance is only useful for the same host; when it exists
	// send it right away (solver UA + cookie), otherwise plain.
	resp, body, err := do(jar)
	if err != nil {
		return actool.Errorf("cf_fetch: " + err.Error()), nil
	}
	challenge := cfIsChallenge(resp, body)
	out := cfFetchOutput{URL: rawURL, Method: method, Status: resp.StatusCode, Challenge: challenge}
	out.Headers = cfPickHeaders(resp.Header)

	policyAllowed := false
	taskID := ""
	if ri := agent.RunInfoFrom(ctx); ri.TaskID > 0 {
		taskID = strconv.FormatInt(ri.TaskID, 10)
		if s.m != nil && s.m.pg != nil {
			if pol, err := s.m.pg.GetActionPolicyByTask(ri.TaskID); err == nil && pol.AllowCFBypass {
				policyAllowed = true
			}
		}
	}
	cfg, _ := s.cfConfig()
	bypassAllowed := policyAllowed || cfg.Enabled

	if challenge && bypassAllowed {
		if cfg.SolverURL == "" {
			out.Note = "cloudflare challenge detected; solver_url is not configured"
		} else if solveKey, ok, why := s.cfReserveSolve(taskID, u.Hostname()); !ok {
			out.Note = why
		} else {
			sol, serr := cfSolve(ctx, cfg.SolverURL, rawURL)
			if serr != nil {
				out.SolverStatus = "error"
				out.Note = "solver failed: " + serr.Error() + "; returning the plain response"
				s.cfReleaseSolve(taskID, solveKey, false)
			} else {
				out.SolverStatus = sol.Status
				newJar := &cfJar{UserAgent: sol.Solution.UserAgent, Cookies: sol.Solution.Cookies, SavedAt: time.Now().UTC()}
				if sol.Solution.UserAgent == "" && len(sol.Solution.Cookies) == 0 {
					out.Note = "solver returned no userAgent/cookies; returning the plain response"
					s.cfReleaseSolve(taskID, solveKey, false)
				} else {
					if newJar.UserAgent == "" && cfg.UserAgent != "" {
						newJar.UserAgent = cfg.UserAgent
					}
					s.cfStoreJar(u.Hostname(), newJar)
					s.cfReleaseSolve(taskID, solveKey, true)
					out.CFBypass = true
					out.SolverUserAgent = newJar.UserAgent
					resp2, body2, rerr := do(newJar)
					if rerr != nil {
						out.Note = "solver succeeded but retry failed: " + rerr.Error()
					} else {
						resp, body = resp2, body2
						out.Status = resp.StatusCode
						out.Headers = cfPickHeaders(resp.Header)
						out.Challenge = cfIsChallenge(resp, body)
						if out.Challenge {
							out.Note = "challenge persisted after one solver retry; not retried again"
						}
					}
				}
			}
		}
	} else if challenge && !bypassAllowed {
		out.Note = "cloudflare challenge detected; bypass not allowed (set action policy allow_cf_bypass=true or enable cf_bypass_enabled)"
	}
	out.ElapsedMS = time.Since(start).Milliseconds()
	if len(body) > cfMaxBodyBytes {
		body = body[:cfMaxBodyBytes]
		out.Truncated = true
	}
	out.Body = string(body)
	return jsonResult(out)
}

// cfReserveSolve enforces the per-host (5m) and per-task (10) solver caps. It
// returns an opaque solve key (taskID+"|"+host) and whether a solve is allowed.
func (s *Server) cfReserveSolve(taskID, host string) (string, bool, string) {
	now := time.Now()
	host = strings.ToLower(host)
	s.cfMu.Lock()
	defer s.cfMu.Unlock()
	if s.cfSolves == nil {
		s.cfSolves = map[string][]time.Time{}
	}
	key := taskID + "|" + host
	// per-host cap across all tasks: one solve per host per 5 minutes.
	for k, tss := range s.cfSolves {
		if !strings.HasSuffix(k, "|"+host) {
			continue
		}
		kept := tss[:0]
		for _, t := range tss {
			if now.Sub(t) < cfHostSolveInterval {
				kept = append(kept, t)
			}
		}
		s.cfSolves[k] = kept
		if len(kept) > 0 {
			return key, false, "one solver call per host per 5 minutes already spent; returning the plain response"
		}
	}
	if taskID != "" {
		var taskTotal int
		for k, tss := range s.cfSolves {
			if strings.HasPrefix(k, taskID+"|") {
				taskTotal += len(tss)
			}
		}
		if taskTotal >= cfMaxSolvesPerTask {
			return key, false, fmt.Sprintf("task solver cap reached (%d solves); returning the plain response", cfMaxSolvesPerTask)
		}
	}
	return key, true, ""
}

func (s *Server) cfReleaseSolve(taskID, key string, used bool) {
	s.cfMu.Lock()
	defer s.cfMu.Unlock()
	if s.cfSolves == nil {
		s.cfSolves = map[string][]time.Time{}
	}
	if used {
		s.cfSolves[key] = append(s.cfSolves[key], time.Now())
	}
}

// cfIsChallenge reports whether a response looks like a Cloudflare challenge.
func cfIsChallenge(resp *http.Response, body []byte) bool {
	if resp == nil {
		return false
	}
	if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusServiceUnavailable && resp.StatusCode != http.StatusTooManyRequests {
		return false
	}
	if strings.Contains(strings.ToLower(resp.Header.Get("cf-mitigated")), "challenge") {
		return true
	}
	server := strings.ToLower(resp.Header.Get("Server"))
	if !strings.Contains(server, "cloudflare") {
		return false
	}
	b := strings.ToLower(string(body))
	for _, marker := range []string{"just a moment", "cf-chl", "challenge-platform", "attention required", "checking if the site connection is secure", "cf-challenge", "cf_chl_opt"} {
		if strings.Contains(b, marker) {
			return true
		}
	}
	return false
}

func cfPickHeaders(h http.Header) map[string][]string {
	out := map[string][]string{}
	for _, k := range []string{"Content-Type", "Server", "Cf-Mitigated", "Cf-Ray", "Location", "Set-Cookie", "Content-Length"} {
		if v := h.Values(k); len(v) > 0 {
			out[k] = v
		}
	}
	return out
}

// cfHTTPClient builds the client for cf_fetch: egress governor applied, task
// recording proxy + CA when capture is on (so the request lands in the traffic
// store and quotes/receipts work), pinned dialer for the direct path.
func (s *Server) cfHTTPClient() *http.Client {
	base := &http.Transport{Proxy: http.ProxyFromEnvironment}
	if s.m != nil {
		if proxy := s.m.ProxyAddr(); proxy != "" {
			if pu, err := url.Parse(proxy); err == nil {
				base.Proxy = http.ProxyURL(pu)
				if ca := s.m.ProxyCACert(); ca != "" {
					if pem, err := os.ReadFile(ca); err == nil {
						pool := x509.NewCertPool()
						pool.AppendCertsFromPEM(pem)
						base.TLSClientConfig = &tls.Config{RootCAs: pool}
					}
				}
			}
		}
	}
	base.DialContext = intercept.PinnedDialer("cf_fetch", true)
	return &http.Client{
		Timeout:       125 * time.Second,
		Transport:     egress.Current().Transport("cf_fetch", base),
		CheckRedirect: intercept.RedirectCheck("cf_fetch"),
	}
}

func (s *Server) cfJarFor(host string) *cfJar {
	host = strings.ToLower(host)
	s.cfMu.Lock()
	jar := s.cfJars[host]
	s.cfMu.Unlock()
	if jar.UserAgent != "" || len(jar.Cookies) > 0 {
		cp := jar
		return &cp
	}
	// Persisted jar on disk.
	if s.dataDir != "" {
		if raw, err := os.ReadFile(filepath.Join(s.dataDir, "cf_jars", sanitizeHostFile(host)+".json")); err == nil {
			var j cfJar
			if json.Unmarshal(raw, &j) == nil && (j.UserAgent != "" || len(j.Cookies) > 0) {
				s.cfMu.Lock()
				s.cfJars[host] = j
				s.cfMu.Unlock()
				return &j
			}
		}
	}
	return nil
}

func (s *Server) cfStoreJar(host string, jar *cfJar) {
	host = strings.ToLower(host)
	s.cfMu.Lock()
	if s.cfJars == nil {
		s.cfJars = map[string]cfJar{}
	}
	s.cfJars[host] = *jar
	s.cfMu.Unlock()
	if s.dataDir == "" {
		return
	}
	dir := filepath.Join(s.dataDir, "cf_jars")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	raw, _ := json.Marshal(jar)
	path := filepath.Join(dir, sanitizeHostFile(host)+".json")
	if err := os.WriteFile(path, raw, 0o600); err == nil {
		_ = os.Chmod(path, 0o600)
	}
}

func sanitizeHostFile(host string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(host) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	if b.Len() == 0 {
		return "host"
	}
	return b.String()
}

// seedCFFetch registers the cf_fetch tool with the default bindings.
func (s *Server) seedCFFetch() error {
	t := s.cfFetchTool()
	schema, _ := json.Marshal(t.InputSchema())
	return s.m.pg.SeedTool(t.Name(), t.Description(), schema, json.RawMessage(`["worker","planner","pentest","assistant"]`))
}
