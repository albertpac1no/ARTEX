package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestReportRendersOOBEvidenceLine(t *testing.T) {
	node := &db.Node{ID: 41, Kind: db.KindFinding, Payload: []byte(`{"vulnclass":"ssrf","name":"Blind SSRF","severity":"high","summary":"blind ssrf in avatars"}`)}
	observed := time.Date(2026, 12, 14, 18, 0, 0, 0, time.UTC)
	in := Input{
		Title: "oob", Goal: "goal", GeneratedAt: observed,
		Findings: []*db.Node{node},
		OOBEvidence: map[int64][]db.FindingOOBEvidence{
			41: {{
				ID: 1, FindingID: 7, TaskID: 3, AllocationID: "abc123", Host: "ssrf-1.abc123.callbacks.example",
				Protocol: "dns", ObservedAt: &observed, Note: "callback from avatar URL fetcher",
			}},
		},
	}
	md := Markdown(in)
	want := "- **OOB evidence**: `ssrf-1.abc123.callbacks.example` (dns, allocation `abc123`, observed 2026-12-14 18:00:00 UTC) — callback from avatar URL fetcher (supporting; verification unchanged by OOB alone)"
	if !strings.Contains(md, want) {
		t.Fatalf("report missing OOB evidence line:\n%s", md)
	}
	if strings.Contains(md, "verified") && strings.Contains(md, "Verification**: Verified") {
		// OOB evidence alone must not upgrade verification.
		t.Fatalf("OOB evidence changed verification summary:\n%s", md)
	}

	// Without OOB evidence the line is absent and nil map is safe.
	plain := Markdown(Input{Title: "oob", Goal: "goal", GeneratedAt: observed, Findings: []*db.Node{node}})
	if strings.Contains(plain, "OOB evidence") {
		t.Fatalf("unexpected OOB evidence line without evidence:\n%s", plain)
	}
	// Multiple callbacks render on one line.
	second := time.Date(2026, 12, 14, 18, 5, 0, 0, time.UTC)
	multi := Markdown(Input{Title: "oob", Goal: "goal", GeneratedAt: observed, Findings: []*db.Node{node}, OOBEvidence: map[int64][]db.FindingOOBEvidence{
		41: {
			{Host: "a.example", AllocationID: "a"},
			{Host: "b.example", Protocol: "http", ObservedAt: &second},
		},
	}})
	if !strings.Contains(multi, "`a.example` (allocation `a`); `b.example` (http, observed 2026-12-14 18:05:00 UTC)") {
		t.Fatalf("multi evidence line wrong:\n%s", multi)
	}
}
