package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestRemediationForMappings(t *testing.T) {
	cases := []struct {
		vulnClass string
		wantTitle string
	}{
		{"sql-injection", "Use parameterized SQL queries"},
		{"CWE-79", "Context-aware output encoding and CSP"},
		{"ssrf", "Allowlist outbound URLs and block internal ranges"},
		{"stored-xss", "Context-aware output encoding and CSP"},
		{"cwe-78: command injection", "Avoid the shell; pass argv arrays"},
	}
	for _, c := range cases {
		got := RemediationFor(c.vulnClass)
		if len(got) == 0 || got[0].Title != c.wantTitle {
			t.Errorf("%s -> %+v, want %q", c.vulnClass, got, c.wantTitle)
		}
	}
	// Unknown class: generic process guidance, never a fabricated patch.
	got := RemediationFor("some-unknown-bug-class")
	if len(got) != 1 || got[0].Category != "process" {
		t.Fatalf("unknown = %+v", got)
	}
	// Explicit CWE list is deduplicated and stable.
	dup := RemediationFor("sql-injection", "CWE-89", "cwe-89")
	if len(dup) != 1 || dup[0].Title != "Use parameterized SQL queries" {
		t.Fatalf("dup = %+v", dup)
	}
}

func TestMarkdownRendersRemediation(t *testing.T) {
	node := &db.Node{ID: 10, Kind: db.KindFinding, Payload: []byte(`{"vulnclass":"some-unknown-bug-class","name":"weird","severity":"low","summary":"s"}`)}
	in := Input{
		Title: "t", GeneratedAt: time.Unix(0, 0).UTC(),
		Findings: []*db.Node{node},
		Quality:  map[int64]db.FindingQuality{},
	}
	md := Markdown(in)
	if !strings.Contains(md, "#### Remediation") || !strings.Contains(md, "Validate and harden the affected functionality") {
		t.Fatalf("remediation missing:\n%s", md)
	}
	// A known class gets its specific advice.
	node2 := &db.Node{ID: 11, Kind: db.KindFinding, Payload: []byte(`{"vulnclass":"sql-injection","name":"sqli","severity":"high","summary":"s"}`)}
	md2 := Markdown(Input{Title: "t", Findings: []*db.Node{node2}, Quality: map[int64]db.FindingQuality{}})
	if !strings.Contains(md2, "Use parameterized SQL queries") {
		t.Fatalf("sqli remediation missing:\n%s", md2)
	}
}

func TestBuildDefenseBrief(t *testing.T) {
	f := &db.DBFinding{ID: 7, VulnClass: "ssrf", Name: "SSRF via avatar URL", Severity: "high", Summary: "server fetches arbitrary URLs", PoELevel: 3, VerificationStatus: "verified", TrafficCount: 2, AssetIDs: []int64{1, 2}}
	b := BuildDefenseBrief(f, time.Unix(0, 0))
	if b.FindingRef != 7 || b.FindingTitle != "SSRF via avatar URL" || len(b.RecommendedActions) == 0 {
		t.Fatalf("brief = %+v", b)
	}
	if b.AttackVector != "server fetches arbitrary URLs" || b.CreatedAt != "1970-01-01T00:00:00Z" {
		t.Fatalf("brief fields = %+v", b)
	}
}
