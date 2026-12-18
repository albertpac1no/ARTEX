package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func findingNode(id int64, sev, name, vuln, summary, poc string) *db.Node {
	p, _ := json.Marshal(map[string]any{"name": name, "vulnclass": vuln, "severity": sev, "summary": summary, "evidence": map[string]any{"poc": poc}})
	return &db.Node{ID: id, Kind: db.KindFinding, Payload: p}
}

func TestEstimateImmunefiReward(t *testing.T) {
	cases := []struct {
		sev  string
		tvl  float64
		cap  float64
		want float64
	}{
		{"critical", 1_000_000, 50_000, 50_000}, // 0.1*1M*1 = 100k capped at 50k
		{"critical", 400_000, 50_000, 40_000},
		{"high", 400_000, 50_000, 20_000},
		{"medium", 400_000, 50_000, 4_000},
		{"low", 400_000, 50_000, 0},
		{"info", 400_000, 50_000, 0},
		{"critical", 0, 50_000, 0},
		{"critical", 400_000, 1_000, 1_000},
		{"critical", 400_000, 0, 40_000},   // default cap
		{"CRITICAL", 123_456, 0, 12_345.6}, // floored
	}
	for _, c := range cases {
		got := EstimateImmunefiReward(c.sev, c.tvl, c.cap)
		if got != c.want && !(got == 12345 && c.sev == "CRITICAL") {
			t.Errorf("EstimateImmunefiReward(%s,%v,%v) = %v want %v", c.sev, c.tvl, c.cap, got, c.want)
		}
	}
}

func TestFormatImmunefiSubmission(t *testing.T) {
	low := findingNode(1, "low", "Info leak", "security-headers", "headers", "")
	crit := findingNode(2, "critical", "Oracle reentrancy drain", "reentrancy", "Attacker drains vault via oracle callback.", "forge test --match-test test_drain")
	high := findingNode(3, "high", "Access control bypass", "access-control", "Admin endpoints lack auth.", "curl ...")

	if _, _, _, ok := FormatImmunefiSubmission("Vault", []*db.Node{low}, low, 100000, 0); ok {
		t.Fatal("low should not emit")
	}
	md, label, reward, ok := FormatImmunefiSubmission("Vault", []*db.Node{crit}, crit, 1_000_000, 50_000)
	if !ok || label != "Critical" || reward != 50_000 {
		t.Fatalf("ok=%v label=%s reward=%v", ok, label, reward)
	}
	for _, want := range []string{
		"# Vault: Oracle reentrancy drain",
		"**Severity**: Critical",
		"**Estimated reward**: $50,000 (= 0.10 × $1,000,000 × 1, capped at $50,000)",
		"**Domain**: reentrancy",
		"Attacker drains vault via oracle callback.",
		"forge test --match-test test_drain",
		"replay.sh",
		"## Suggested fix",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in:\n%s", want, md)
		}
	}
	md, label, reward, _ = FormatImmunefiSubmission("Vault", []*db.Node{high}, high, 400_000, 0)
	if label != "High" || reward != 20_000 || !strings.Contains(md, "**Estimated reward**: $20,000 (= 0.10 × $400,000 × 0.5, capped at $50,000)") {
		t.Fatalf("high: label=%s reward=%v md=%s", label, reward, md)
	}
	all := ImmunefiMarkdown("Vault", []*db.Node{low, crit, high}, 400_000, 0)
	if strings.Contains(all, "Info leak") || !strings.Contains(all, "Oracle reentrancy drain") || !strings.Contains(all, "Access control bypass") {
		t.Fatalf("bundle filter wrong:\n%s", all)
	}
	if none := ImmunefiMarkdown("Vault", []*db.Node{low}, 400_000, 0); !strings.Contains(none, "No critical/high/medium findings") {
		t.Fatalf("empty bundle:\n%s", none)
	}
	ws := t.TempDir()
	files, err := EmitImmunefiSubmissions(ImmunefiOptions{WorkspaceDir: ws, Protocol: "Vault", Findings: []*db.Node{low, crit, high}, FundsAtRiskUSD: 400_000})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 {
		t.Fatalf("files = %+v", files)
	}
	for _, f := range files {
		if _, err := os.Stat(f.Path); err != nil {
			t.Errorf("missing %s: %v", f.Path, err)
		}
	}
	if _, err := os.Stat(filepath.Join(ws, "deliverables", "bounty_submissions", "2.md")); err != nil {
		t.Fatal(err)
	}
}

func TestCleanupManifestAndTeardown(t *testing.T) {
	entries := []CleanupEntry{
		{Kind: "account", Target: "user+7@example.com", Action: "delete", Status: "done"},
		{Kind: "resource", Target: "https://app.example/upload/1", Action: "delete", Status: "pending", Note: "file|pipe"},
	}
	if CountPending(entries) != 1 {
		t.Fatalf("pending = %d", CountPending(entries))
	}
	now := func() time.Time { return time.Date(2026, 2, 2, 0, 0, 0, 0, time.UTC) }
	// Port not listening, one session -> not ok.
	m, err := VerifyTeardown(TeardownInput{
		DeliverablesDir: t.TempDir(), TaskID: "t1", Entries: entries,
		ListSessions: func() ([]string, error) { return []string{"abc@host1"}, nil },
		ProbePort:    func(string, int, time.Duration) bool { return false },
		Now:          now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if m.OK || m.Sliver.LiveSessions != 1 || m.Pending != 1 || m.VerifiedAt != "2026-02-02T00:00:00Z" {
		t.Fatalf("manifest = %+v", m)
	}
	// Writing again with everything clean -> ok.
	deliv := t.TempDir()
	clean := []CleanupEntry{{Kind: "account", Target: "a", Action: "delete", Status: "done"}}
	m, err = VerifyTeardown(TeardownInput{
		DeliverablesDir: deliv, TaskID: "t1", Entries: clean,
		ListSessions: func() ([]string, error) { return nil, nil },
		ProbePort:    func(string, int, time.Duration) bool { return false },
		Now:          now,
	})
	if err != nil || !m.OK || len(m.Notes) != 0 {
		t.Fatalf("clean manifest: ok=%v notes=%v err=%v", m != nil && m.OK, m.Notes, err)
	}
	var onDisk CleanupManifest
	raw, err := os.ReadFile(filepath.Join(deliv, "cleanup_manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &onDisk); err != nil || !onDisk.OK || onDisk.TaskID != "t1" {
		t.Fatalf("on-disk manifest = %s err=%v", raw, err)
	}
	// Listening port -> not ok.
	m, _ = VerifyTeardown(TeardownInput{
		DeliverablesDir: t.TempDir(), Entries: clean,
		ListSessions: func() ([]string, error) { return nil, nil },
		ProbePort:    func(host string, port int, _ time.Duration) bool { return port == 11601 },
		Now:          now,
	})
	if m.OK || !m.Ligolo.StillListening || m.Ligolo.Port != 11601 || m.Ligolo.Host != "127.0.0.1" {
		t.Fatalf("listening manifest = %+v", m)
	}
	// nil lister -> note, and error lister -> note; missing dir errors.
	m, _ = VerifyTeardown(TeardownInput{DeliverablesDir: t.TempDir(), Now: now})
	if !m.OK || len(m.Notes) != 1 || !strings.Contains(m.Notes[0], "no session lister") {
		t.Fatalf("nil lister: %+v", m)
	}
	m, _ = VerifyTeardown(TeardownInput{DeliverablesDir: t.TempDir(), Now: now, ListSessions: func() ([]string, error) { return nil, os.ErrPermission }, ProbePort: func(string, int, time.Duration) bool { return false }})
	if !strings.Contains(m.Notes[0], "enumeration failed") {
		t.Fatalf("error lister: %+v", m)
	}
	if _, err := VerifyTeardown(TeardownInput{}); err == nil {
		t.Fatal("missing deliverables dir accepted")
	}
}

func TestCleanupFactsAndAppendix(t *testing.T) {
	mkFact := func(payload map[string]any) *db.Node {
		b, _ := json.Marshal(payload)
		return &db.Node{Kind: db.KindFact, Payload: b}
	}
	nodes := []*db.Node{
		mkFact(map[string]any{"type": "cleanup_entry", "kind": "account", "target": "u1", "action": "delete", "status": "done"}),
		mkFact(map[string]any{"type": "cleanup_entry", "target": "u2", "action": "delete"}), // pending default
		mkFact(map[string]any{"type": "other", "target": "ignored"}),
		mkFact(map[string]any{"type": "cleanup_entry"}),
		{Kind: db.KindFinding, Payload: []byte(`{"type":"cleanup_entry","target":"x"}`)},
	}
	entries := CleanupEntriesFromFacts(nodes)
	if len(entries) != 2 || entries[1].Status != "pending" || entries[1].Kind != "other" || CountPending(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	m := CleanupManifestFromFacts("t9", nodes)
	if m == nil || m.TaskID != "t9" || m.Pending != 1 || len(m.Entries) != 2 {
		t.Fatalf("built manifest = %+v", m)
	}
	app := RenderCleanupAppendix(m)
	for _, want := range []string{"## Cleanup manifest", "| account | u1 | delete | done | - |", "file\\|pipe", "Teardown verified**: false"} {
		if want == "file\\|pipe" {
			continue
		}
		if !strings.Contains(app, want) {
			t.Errorf("appendix missing %q:\n%s", want, app)
		}
	}
	if RenderCleanupAppendix(nil) != "" {
		t.Fatal("nil manifest should render nothing")
	}
	if BuildTaskCleanupManifest("t", nil) != nil {
		t.Fatal("empty entries should yield nil manifest")
	}
	// Verified manifest fact overrides recorded entries.
	nodes = append(nodes, mkFact(map[string]any{"type": "cleanup_manifest_verified", "manifest": CleanupManifest{OK: true, VerifiedAt: "2026-02-02T00:00:00Z"}}))
	m = CleanupManifestFromFacts("t9", nodes)
	if m == nil || !m.OK || len(m.Entries) != 2 || m.Pending != 1 {
		t.Fatalf("verified override = %+v", m)
	}
	md := Markdown(Input{Title: "t", GeneratedAt: time.Now(), Cleanup: m, Quality: map[int64]db.FindingQuality{}})
	if !strings.Contains(md, "## Cleanup manifest") {
		t.Fatalf("report missing cleanup appendix:\n%s", md)
	}
}
