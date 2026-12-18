package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

func TestOriginDiscoverParsers(t *testing.T) {
	apex := "example.com"
	crt := []byte(`[{"name_value":"www.example.com\n*.example.com"},{"common_name":"mail.example.com"},{"name_value":"other.org"}]`)
	if got := parseCrtShHosts(crt, apex); strings.Join(got, ",") != "example.com,mail.example.com,www.example.com" {
		t.Fatalf("crt.sh hosts = %v", got)
	}
	cs := []byte(`[{"dns_names":["api.example.com","*.api.example.com","evil.example.com.attacker.net"]}]`)
	if got := parseCertSpotterHosts(cs, apex); strings.Join(got, ",") != "api.example.com" {
		t.Fatalf("certspotter hosts = %v", got)
	}
	ht := "host,ip\nwww.example.com,203.0.114.10\nexample.com,203.0.114.11\nother.org,198.51.100.5\n"
	got := parseHackerTargetIPs(ht, apex)
	if len(got) != 2 || got[0].IP != "203.0.114.10" || got[0].Via != "www.example.com" || got[1].IP != "203.0.114.11" {
		t.Fatalf("hackertarget = %+v", got)
	}
	if loose := parseHackerTargetIPs("error: 1.2.3.4 not found 5.6.7.8", apex); len(loose) != 2 {
		t.Fatalf("hackertarget loose = %+v", loose)
	}
	html := `<table><tr><td>203.0.114.20</td><td>2024-01-01</td></tr><tr><td>203.0.114.21</td></tr></table>`
	if got := parseViewDNSIPs(html); strings.Join(got, ",") != "203.0.114.20,203.0.114.21" {
		t.Fatalf("viewdns rows = %v", got)
	}
	if got := parseViewDNSIPs(`<div>1.2.3.4 5.6.7.8</div>`); strings.Join(got, ",") != "1.2.3.4,5.6.7.8" {
		t.Fatalf("viewdns loose = %v", got)
	}
	st := []byte(`{"records":[{"values":[{"ip":"203.0.114.30"},{"ip":"203.0.114.31"}]}]}`)
	if got := parseSecurityTrailsIPs(st); strings.Join(got, ",") != "203.0.114.30,203.0.114.31" {
		t.Fatalf("securitytrails = %v", got)
	}
	sh := []byte(`{"data":[{"type":"A","value":"203.0.114.40"},{"type":"NS","value":"ns1.example.com"}]}`)
	if got := parseShodanIPs(sh); strings.Join(got, ",") != "203.0.114.40" {
		t.Fatalf("shodan = %v", got)
	}
	ce := []byte(`{"result":{"hits":[{"ip":"203.0.114.50"},{"ip":"203.0.114.51"}]}}`)
	if got := parseCensysIPs(ce); strings.Join(got, ",") != "203.0.114.50,203.0.114.51" {
		t.Fatalf("censys = %v", got)
	}
}

func TestOriginFingerprinting(t *testing.T) {
	base := []byte(`<html><head><title>Example App</title></head><body>` + strings.Repeat("x", 900) + `</body></html>`)
	// Same title, different length -> confirmed via title match.
	if ok, _, title, note := compareOriginFingerprint(base, true, 200, []byte(`<html><title>Example App</title><body>short</body></html>`)); !ok || !title || !strings.Contains(note, "fingerprint match") {
		t.Fatalf("title match: ok=%v title=%v note=%q", ok, title, note)
	}
	// Different title, length within 10% -> confirmed via length.
	cand := []byte(`<html><head><title>Other</title></head><body>` + strings.Repeat("x", 890) + `</body></html>`)
	if ok, delta, title, _ := compareOriginFingerprint(base, true, 200, cand); !ok || title || delta > int64(len(base))/10 {
		t.Fatalf("length match: ok=%v delta=%v title=%v", ok, delta, title)
	}
	// Different title and length, 5xx -> not confirmed.
	if ok, _, _, note := compareOriginFingerprint(base, true, 502, []byte(`bad gateway`)); ok || !strings.Contains(note, "status 502") {
		t.Fatalf("502: ok=%v note=%q", ok, note)
	}
	// 3xx with same title is still confirmed; no baseline never confirms.
	if ok, _, _, _ := compareOriginFingerprint(base, true, 301, base); !ok {
		t.Fatal("3xx same title should confirm")
	}
	if ok, _, _, note := compareOriginFingerprint(nil, false, 200, base); ok || !strings.Contains(note, "no baseline") {
		t.Fatalf("no baseline: ok=%v note=%q", ok, note)
	}
	if title := extractHTMLTitle("<html><TITLE>\n  Hello   World\n</TITLE>"); title != "Hello World" {
		t.Fatalf("title = %q", title)
	}
}

func TestOriginCandidateFiltering(t *testing.T) {
	for _, ip := range []string{"1.1.1.1", "203.0.114.5"} {
		if !isPublicOriginIPv4(ip) {
			t.Errorf("%s should be public", ip)
		}
	}
	for _, ip := range []string{"10.0.0.1", "127.0.0.1", "192.168.1.1", "172.16.0.1", "169.254.1.1", "224.0.0.1", "100.64.0.1", "255.255.255.255", "not-an-ip", "::1"} {
		if isPublicOriginIPv4(ip) {
			t.Errorf("%s should not be public IPv4", ip)
		}
	}
	for _, ip := range []string{"104.16.1.1", "172.64.0.1", "162.158.0.1", "173.245.48.5"} {
		if !isCloudflareIP(ip) {
			t.Errorf("%s should be Cloudflare", ip)
		}
	}
	if isCloudflareIP("203.0.114.5") || isCloudflareIP("nope") {
		t.Error("non-Cloudflare reported as Cloudflare")
	}
}

func TestOriginDiscoverRunFiltersAndCaps(t *testing.T) {
	t.Setenv("SECURITYTRAILS_API_KEY", "")
	t.Setenv("SHODAN_API_KEY", "")
	t.Setenv("CENSYS_API_ID", "")
	t.Setenv("CENSYS_API_SECRET", "")
	envOrigin = func(string) string { return "" }
	var probeCount int
	// 25 distinct public non-CF IPs from viewdns + a CF one + a private one.
	var rows strings.Builder
	for i := 1; i <= 25; i++ {
		fmt.Fprintf(&rows, "<tr><td>203.0.114.%d</td></tr>", i)
	}
	rows.WriteString("<tr><td>104.16.1.1</td></tr><tr><td>10.0.0.5</td></tr>")
	fetch := func(ctx context.Context, rawURL string, _ map[string]string) (int, []byte, error) {
		switch {
		case strings.HasPrefix(rawURL, "https://crt.sh/"):
			return 200, []byte(`[{"name_value":"www.example.com"}]`), nil
		case strings.HasPrefix(rawURL, "https://api.certspotter.com/"):
			return 200, []byte(`[]`), nil
		case strings.HasPrefix(rawURL, "https://api.hackertarget.com/"):
			return 503, []byte(`unavailable`), nil
		case strings.HasPrefix(rawURL, "https://viewdns.info/"):
			return 200, []byte(rows.String()), nil
		case rawURL == "https://example.com/":
			return 200, []byte(`<html><title>Public</title></html>`), nil
		}
		return 404, nil, nil
	}
	resolve := func(ctx context.Context, host string) ([]string, error) {
		if host == "www.example.com" {
			return []string{"203.0.114.100", "104.16.1.1"}, nil
		}
		return nil, nil
	}
	deps := &originDiscoverDeps{
		fetch:   fetch,
		resolve: resolve,
		probe: func(ctx context.Context, ip, apex string) (int, []byte, error) {
			probeCount++
			if ip == "203.0.114.1" {
				return 200, []byte(`<html><title>Public</title></html>`), nil
			}
			return 200, []byte(`<html><title>Different vhost</title><body>nope</body></html>`), nil
		},
	}
	res := runOriginDiscover(context.Background(), deps, "example.com", true)
	if len(res.Candidates) != originDiscoverMaxCandidates || !res.Truncated {
		t.Fatalf("candidates=%d truncated=%v, want capped at %d", len(res.Candidates), res.Truncated, originDiscoverMaxCandidates)
	}
	if probeCount != originDiscoverMaxCandidates {
		t.Fatalf("probe count = %d", probeCount)
	}
	confirmed := 0
	for _, c := range res.Candidates {
		if c.IP == "104.16.1.1" || c.IP == "10.0.0.5" {
			t.Fatalf("filtered IP leaked into candidates: %+v", c)
		}
		if c.Confirmed {
			confirmed++
			if c.IP != "203.0.114.1" {
				t.Fatalf("unexpected confirmed candidate %+v", c)
			}
		}
	}
	if confirmed != 1 {
		t.Fatalf("confirmed = %d, want 1", confirmed)
	}
	if len(res.Errors) != 1 || res.Errors[0].Source != "hackertarget" {
		t.Fatalf("errors = %+v", res.Errors)
	}
	md := renderOriginDeliverable(res)
	if !strings.Contains(md, "# Origin IP Discovery") || !strings.Contains(md, "`203.0.114.1`") || !strings.Contains(md, "truncated at 20") {
		t.Fatalf("deliverable = %s", md)
	}
	// validate=false skips probing.
	probeCount = 0
	res = runOriginDiscover(context.Background(), deps, "example.com", false)
	if probeCount != 0 || len(res.Candidates) == 0 {
		t.Fatalf("validate=false probed %d candidates", probeCount)
	}
}

func TestOriginDiscoverToolPreconditionsAndNoScopeMutation(t *testing.T) {
	envOrigin = func(string) string { return "" }
	s, _ := newCFTestServer(t)
	m := s.m
	task, err := m.CreateTask("origin discover", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})

	var probes int
	s.originDeps = &originDiscoverDeps{
		fetch: func(ctx context.Context, rawURL string, _ map[string]string) (int, []byte, error) {
			switch {
			case strings.HasPrefix(rawURL, "https://viewdns.info/"):
				return 200, []byte(`<tr><td>203.0.114.7</td></tr>`), nil
			case strings.HasPrefix(rawURL, "https://crt.sh/"):
				return 200, []byte(`[]`), nil
			case strings.HasPrefix(rawURL, "https://api.certspotter.com/"):
				return 200, []byte(`[]`), nil
			case strings.HasPrefix(rawURL, "https://api.hackertarget.com/"):
				return 200, []byte(`host,ip`), nil
			case rawURL == "https://example.com/":
				return 200, []byte(`<html><title>Example</title>` + strings.Repeat("a", 500) + `</html>`), nil
			}
			return 404, nil, nil
		},
		resolve: func(ctx context.Context, host string) ([]string, error) { return nil, nil },
		probe: func(ctx context.Context, ip, apex string) (int, []byte, error) {
			probes++
			if ip != "203.0.114.7" || apex != "example.com" {
				t.Errorf("probe(%q, %q)", ip, apex)
			}
			return 200, []byte(`<html><title>Example</title>` + strings.Repeat("a", 500) + `</html>`), nil
		},
	}
	tool := s.toolOriginDiscover()
	call := func(c context.Context, body string) (bool, string) {
		res, err := tool.Call(c, json.RawMessage(body), nil)
		if err != nil {
			return true, err.Error()
		}
		return res.IsError, res.Flatten()
	}

	// Invalid apex and missing task context.
	if isErr, text := call(ctx, `{"apex":"not a domain!"}`); !isErr {
		t.Fatalf("invalid apex accepted: %s", text)
	}
	if isErr, text := call(context.Background(), `{"apex":"example.com"}`); !isErr || !strings.Contains(text, "task context") {
		t.Fatalf("missing task context: isErr=%v %s", isErr, text)
	}
	// Apex not in task scope -> refusal, nothing probed.
	if isErr, text := call(ctx, `{"apex":"example.com"}`); !isErr || !strings.Contains(text, "not a declared root_domain") || probes != 0 {
		t.Fatalf("scope precondition: isErr=%v probes=%d %s", isErr, probes, text)
	}
	if _, err := m.pg.Assets().AddOperatorScope(taskID, "root_domain", "example.com", "test"); err != nil {
		t.Fatal(err)
	}
	// In scope but allow_origin_probe unset -> refusal, nothing probed.
	if isErr, text := call(ctx, `{"apex":"example.com"}`); !isErr || !strings.Contains(text, "allow_origin_probe") || probes != 0 {
		t.Fatalf("policy precondition: isErr=%v probes=%d %s", isErr, probes, text)
	}
	if err := task.Store.SetActionPolicy(db.ActionPolicy{AllowOriginProbe: true}, "test"); err != nil {
		t.Fatal(err)
	}
	// Gate on without an interceptor -> the target gate blocks (fail closed).
	gated := intercept.WithTargetScope(ctx, intercept.TargetScope{TaskID: task.ID, Enabled: func() bool { return true }})
	if isErr, text := call(gated, `{"apex":"example.com"}`); !isErr || !strings.Contains(text, "target gate") || probes != 0 {
		t.Fatalf("gate block: isErr=%v probes=%d %s", isErr, probes, text)
	}
	// Gate off in test scope -> proceeds.
	ungated := intercept.WithTargetScope(ctx, intercept.TargetScope{TaskID: task.ID, Enabled: func() bool { return false }})
	scopeBefore, err := m.pg.Assets().ListTaskScope(taskID)
	if err != nil {
		t.Fatal(err)
	}
	isErr, text := call(ungated, `{"apex":"https://EXAMPLE.com."}`)
	if isErr {
		t.Fatalf("origin_discover failed: %s", text)
	}
	var out struct {
		Apex         string            `json:"apex"`
		Candidates   []originCandidate `json:"candidates"`
		ConfirmedIPs []string          `json:"confirmed_ips"`
		Deliverable  string            `json:"deliverable_md"`
		ScopeChanged bool              `json:"scope_changed"`
		FactID       int64             `json:"fact_id"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("output not JSON: %v %s", err, text)
	}
	if out.Apex != "example.com" || len(out.Candidates) != 1 || !out.Candidates[0].Confirmed || len(out.ConfirmedIPs) != 1 || out.ScopeChanged || out.FactID == 0 || !strings.Contains(out.Deliverable, "Origin IP Discovery") || probes != 1 {
		t.Fatalf("unexpected output: %+v probes=%d", out, probes)
	}
	// Scope is unchanged: only the root_domain row exists, no ip row was added.
	scopeAfter, err := m.pg.Assets().ListTaskScope(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(scopeAfter) != len(scopeBefore) {
		t.Fatalf("scope mutated: before=%+v after=%+v", scopeBefore, scopeAfter)
	}
	for _, sc := range scopeAfter {
		if sc.Kind == "ip" {
			t.Fatalf("origin IP auto-promoted to scope: %+v", sc)
		}
	}
	// The candidates were recorded as an origin_candidates fact of this task.
	fact, err := task.Store.GetNode(out.FactID)
	if err != nil || fact == nil || fact.Kind != db.KindFact || fact.Origin != "origin_discover" {
		t.Fatalf("origin_candidates fact (id=%d) not recorded: %+v err=%v", out.FactID, fact, err)
	}
	var factPayload struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(fact.Payload, &factPayload); err != nil || factPayload.Type != "origin_candidates" {
		t.Fatalf("fact payload = %s err=%v", fact.Payload, err)
	}
	// validate=false returns passive candidates without probing.
	probes = 0
	isErr, text = call(ungated, `{"apex":"example.com","validate":false}`)
	if isErr || probes != 0 || !strings.Contains(text, `"confirmed_ips":[]`) {
		t.Fatalf("validate=false: isErr=%v probes=%d %s", isErr, probes, text)
	}
}
