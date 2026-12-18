package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const settingCF = "cf_config"

// cfConfigValue is the stored Cloudflare-bypass configuration. Disabled by
// default; the solver URL must be loopback/private/internal (never an
// arbitrary internet host) unless listed in ARTEX_CF_SOLVER_ALLOW_HOSTS.
type cfConfigValue struct {
	Enabled   bool   `json:"enabled"`
	SolverURL string `json:"solver_url"`
	UserAgent string `json:"user_agent,omitempty"`
}

// ValidateCFSolverURL checks that raw is an http(s) URL whose host is loopback,
// a private IP, a single-label/internal name, or allowlisted by env.
func ValidateCFSolverURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return errors.New("solver_url must be a valid http(s) URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("solver_url scheme must be http or https")
	}
	if u.User != nil {
		return errors.New("solver_url must not carry credentials")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return errors.New("solver_url has no host")
	}
	allow := map[string]bool{}
	for _, h := range strings.Split(os.Getenv("ARTEX_CF_SOLVER_ALLOW_HOSTS"), ",") {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			allow[h] = true
		}
	}
	if allow[host] {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() {
			return nil
		}
		return errors.New("solver_url host must be loopback or private (or allowlisted via ARTEX_CF_SOLVER_ALLOW_HOSTS)")
	}
	if !strings.Contains(host, ".") || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".lan") || strings.HasSuffix(host, ".docker") || host == "host.docker.internal" {
		return nil
	}
	return errors.New("solver_url host must be loopback, private, a single-label/internal name, or allowlisted via ARTEX_CF_SOLVER_ALLOW_HOSTS")
}

func (c cfConfigValue) Validate() error {
	return ValidateCFSolverURL(c.SolverURL)
}

func (s *Server) cfConfig() (cfConfigValue, error) {
	var cfg cfConfigValue
	if s.m != nil && s.m.pg != nil {
		raw, ok, err := s.m.pg.GetSetting(settingCF)
		if err != nil {
			return cfg, errors.New("cannot read Cloudflare-bypass configuration")
		}
		if ok && json.Unmarshal([]byte(raw), &cfg) != nil {
			return cfg, errors.New("invalid stored Cloudflare-bypass configuration")
		}
	}
	if cfg.SolverURL == "" {
		cfg.SolverURL = strings.TrimSpace(os.Getenv("ARTEX_CF_SOLVER_URL"))
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_CF_BYPASS_ENABLED")); v == "1" || strings.EqualFold(v, "true") {
		cfg.Enabled = true
	}
	if cfg.UserAgent == "" {
		cfg.UserAgent = strings.TrimSpace(os.Getenv("ARTEX_CF_USER_AGENT"))
	}
	return cfg, nil
}

func cfPublicConfig(cfg cfConfigValue) map[string]any {
	return map[string]any{
		"enabled":           cfg.Enabled,
		"solver_url":        cfg.SolverURL,
		"solver_configured": cfg.SolverURL != "",
		"user_agent":        cfg.UserAgent,
	}
}

// getCF serves GET /api/settings/cf.
func (s *Server) getCF(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.cfConfig()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, cfPublicConfig(cfg))
}

// putCF serves PUT /api/settings/cf.
func (s *Server) putCF(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled   bool   `json:"enabled"`
		SolverURL string `json:"solver_url"`
		UserAgent string `json:"user_agent"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid Cloudflare-bypass configuration")
		return
	}
	cfg := cfConfigValue{Enabled: req.Enabled, SolverURL: strings.TrimSpace(req.SolverURL), UserAgent: strings.TrimSpace(req.UserAgent)}
	if err := cfg.Validate(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if cfg.Enabled && cfg.SolverURL == "" {
		writeErr(w, 400, "enabled requires a solver_url")
		return
	}
	raw, _ := json.Marshal(cfg)
	if err := s.m.pg.SetSetting(settingCF, string(raw)); err != nil {
		writeErr(w, 500, "cannot save Cloudflare-bypass configuration")
		return
	}
	writeJSON(w, 200, cfPublicConfig(cfg))
}

// testCF serves POST /api/settings/cf/test: checks the solver's /health or /.
func (s *Server) testCF(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.cfConfig()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if cfg.SolverURL == "" {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "solver_url is not configured"})
		return
	}
	base := strings.TrimRight(cfg.SolverURL, "/")
	client := &http.Client{Timeout: 6 * time.Second}
	var lastErr string
	for _, path := range []string{"/health", "/v1"} {
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, base+path, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 500 {
			writeJSON(w, 200, map[string]any{"ok": true, "status": resp.StatusCode, "body": strings.TrimSpace(string(body))})
			return
		}
		lastErr = resp.Status
	}
	writeJSON(w, 200, map[string]any{"ok": false, "error": lastErr})
}

// cfSolverRequest is the FlareSolverr /v1 request body (request.get only).
type cfSolverRequest struct {
	Cmd        string `json:"cmd"`
	URL        string `json:"url"`
	MaxTimeout int    `json:"maxTimeout"`
}

type cfSolverCookie struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Domain string `json:"domain"`
}

type cfSolverResponse struct {
	Status   string `json:"status"`
	Message  string `json:"message"`
	Solution struct {
		URL       string           `json:"url"`
		Status    int              `json:"status"`
		UserAgent string           `json:"userAgent"`
		Cookies   []cfSolverCookie `json:"cookies"`
	} `json:"solution"`
}

// cfSolve asks the FlareSolverr-compatible solver to fetch url (challenge solve).
func cfSolve(ctx context.Context, solverURL, targetURL string) (*cfSolverResponse, error) {
	in := cfSolverRequest{Cmd: "request.get", URL: targetURL, MaxTimeout: 60000}
	raw, _ := json.Marshal(in)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(solverURL, "/")+"/v1", strings.NewReader(string(raw)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 75 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, errors.New("solver HTTP " + resp.Status)
	}
	var out cfSolverResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
