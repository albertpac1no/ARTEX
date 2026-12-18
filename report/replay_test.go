package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func replayFixture() (*db.DBFinding, []ReplayInput) {
	f := &db.DBFinding{ID: 42, VulnClass: "stored-xss", Name: "Stored XSS in profile", Severity: "high"}
	inputs := []ReplayInput{
		{
			Binding: db.FindingTrafficBinding{ID: 1, Role: "proof", Note: "session token replay",
				Snapshot: db.TrafficEvidenceSnapshot{Method: "POST", URL: "https://app.example/api/profile?token=supersecret123", Status: 200, ContentType: "application/json"}},
			ReqBody: []byte(`{"name":"<script>alert(1)</script>","password":"hunter2","apiKey":"sk-abcdef1234567890","Authorization":"Bearer abcdefghijklmnop"}`),
		},
		{
			Binding: db.FindingTrafficBinding{ID: 2, Role: "baseline", Note: "get profile", Snapshot: db.TrafficEvidenceSnapshot{Method: "GET", URL: "https://app.example/api/profile?id=7", Status: 200}},
		},
		{
			Binding: db.FindingTrafficBinding{ID: 3, Role: "supporting", Note: "delete test account (destructive)", Snapshot: db.TrafficEvidenceSnapshot{Method: "DELETE", URL: "https://app.example/api/account/7", Status: 204}},
		},
		{
			Binding: db.FindingTrafficBinding{ID: 4, Role: "supporting", Note: "cleanup", Snapshot: db.TrafficEvidenceSnapshot{Method: "DELETE", URL: "https://app.example/api/items/9", Status: 204}},
		},
	}
	return f, inputs
}

func TestReplayScriptRedactsSecretsAndOmitsDestructive(t *testing.T) {
	f, inputs := replayFixture()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	res := GenerateReplayScript(f, inputs, now, ReplayOptions{})
	script := res.Script
	for _, want := range []string{
		"#!/usr/bin/env bash",
		"# Finding:   #42 [HIGH] Stored XSS in profile",
		"curl -sS --max-time 15 -o /dev/null",
		"-X POST",
		"https://app.example/api/profile?token=REDACTED",
		"\"password\":\"REDACTED\"",
		"\"apiKey\":\"REDACTED\"",
		"\"Authorization\":\"REDACTED\"",
		"<script>alert(1)</script>",
		"https://app.example/api/profile?id=7",
		"ARTEX_REPLAY_BODY",
		"replay complete",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script missing %q\n%s", want, script)
		}
	}
	for _, leak := range []string{"supersecret123", "hunter2", "sk-abcdef1234567890", "Bearer abcdefghijklmnop"} {
		if strings.Contains(script, leak) {
			t.Errorf("script leaks secret %q\n%s", leak, script)
		}
	}
	if len(res.Steps) != 2 || res.Skipped != 2 {
		t.Fatalf("steps=%d skipped=%d", len(res.Steps), res.Skipped)
	}
	if strings.Contains(script, "DELETE") {
		t.Errorf("destructive step not omitted:\n%s", script)
	}
	if !strings.Contains(script, "note 'recorded response status: 200'") {
		t.Errorf("missing recorded status note")
	}
}

func TestReplayScriptIncludeSecretsAndDestructive(t *testing.T) {
	f, inputs := replayFixture()
	res := GenerateReplayScript(f, inputs, time.Now(), ReplayOptions{IncludeSecrets: true, IncludeDestructive: true})
	if !strings.Contains(res.Script, "token=supersecret123") || !strings.Contains(res.Script, "hunter2") {
		t.Errorf("include_secrets should keep values:\n%s", res.Script)
	}
	if !strings.Contains(res.Script, "DELETE") || len(res.Steps) != 4 || res.Skipped != 0 {
		t.Fatalf("destructive steps should be kept: steps=%d skipped=%d", len(res.Steps), res.Skipped)
	}
	if len(res.Steps) != 4 {
		t.Fatalf("steps=%d", len(res.Steps))
	}
}

func TestReplayScriptNoBindingsAndQuoteSafety(t *testing.T) {
	f := &db.DBFinding{ID: 7, Severity: "low", VulnClass: "info-leak"}
	res := GenerateReplayScript(f, nil, time.Now(), ReplayOptions{})
	if !strings.Contains(res.Script, "No replayable HTTP traffic bindings") || len(res.Steps) != 0 {
		t.Fatalf("empty script unexpected:\n%s", res.Script)
	}
	// Single quotes and backticks in URLs/notes must not break out of shell quoting.
	inputs := []ReplayInput{{Binding: db.FindingTrafficBinding{ID: 9, Role: "proof", Note: "it's `rm -rf` safe",
		Snapshot: db.TrafficEvidenceSnapshot{Method: "GET", URL: "https://app.example/x'$(id)"}}}}
	res = GenerateReplayScript(f, inputs, time.Now(), ReplayOptions{})
	if !strings.Contains(res.Script, `'\''`) {
		t.Errorf("single quote not escaped:\n%s", res.Script)
	}
	if strings.Contains(res.Script, "`rm") {
		t.Errorf("backtick leaked into comment:\n%s", res.Script)
	}
	if !strings.Contains(res.Script, "# Finding:   #7 [LOW] info-leak") {
		t.Errorf("header missing:\n%s", res.Script)
	}
}

func TestRedactReplaySecrets(t *testing.T) {
	in := "Authorization: Basic dXNlcjpwYXNz\nX-Api-Key: abcdef\nContent-Type: application/json"
	out, changed := RedactReplaySecrets(in)
	if !changed || strings.Contains(out, "dXNlcjpwYXNz") || strings.Contains(out, "abcdef") || !strings.Contains(out, "Content-Type: application/json") {
		t.Fatalf("redact headers: changed=%v out=%q", changed, out)
	}
	if out, changed := RedactReplaySecrets("nothing secret here"); changed || out != "nothing secret here" {
		t.Fatalf("harmless text changed: %q", out)
	}
}
