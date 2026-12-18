package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestReportRendersArtifactsLine(t *testing.T) {
	node := &db.Node{ID: 42, Kind: db.KindFinding, Payload: []byte(`{"vulnclass":"xss","name":"Stored XSS","severity":"high","summary":"stored xss in comments"}`)}
	now := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	md := Markdown(Input{
		Title: "artifacts", Goal: "goal", GeneratedAt: now,
		Findings: []*db.Node{node},
		Artifacts: map[int64][]db.FindingArtifact{
			42: {
				{ID: 1, FindingID: 9, Kind: "screenshot", Mime: "image/png", Filename: "shot-1.png", SizeBytes: 123 * 1024, SHA256: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789", Note: "payload executed"},
				{ID: 2, FindingID: 9, Kind: "dom", Mime: "text/html", SizeBytes: 512},
			},
		},
	})
	want := "- **Artifacts**: screenshot (image/png, 123 kB, sha256 abcdef012345…) `shot-1.png` — payload executed; dom (text/html, 512 B)"
	if !strings.Contains(md, want) {
		t.Fatalf("report missing artifacts line:\n%s", md)
	}
	if strings.Contains(md, "Verification**: Verified") {
		t.Fatalf("artifacts must not upgrade verification:\n%s", md)
	}
	plain := Markdown(Input{Title: "artifacts", Goal: "goal", GeneratedAt: now, Findings: []*db.Node{node}})
	if strings.Contains(plain, "Artifacts") {
		t.Fatalf("unexpected artifacts line without artifacts:\n%s", plain)
	}
}
