package report

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func endgameNode(id int64, name string) *db.Node {
	payload := fmt.Sprintf(`{"vulnclass":"cwe-79","name":%q,"severity":"high","summary":"summary of %s"}`, name, name)
	return &db.Node{ID: id, Kind: db.KindFinding, Payload: []byte(payload)}
}

func i64p(v int64) *int64 { return &v }

func TestReconcileNoVerifiedNoGaps(t *testing.T) {
	md := Markdown(Input{Title: "t", Findings: []*db.Node{endgameNode(1, "xss")}, Quality: map[int64]db.FindingQuality{}})
	if strings.Contains(md, "Reconciliation") {
		t.Fatalf("unexpected reconciliation section:\n%s", md)
	}
	r := Reconcile(Input{Findings: []*db.Node{endgameNode(1, "xss")}})
	if r.VerifiedCount != 0 || r.ReportedCount != 0 || len(r.Gaps) != 0 {
		t.Fatalf("reconcile = %+v, want empty", r)
	}
}

func TestReconcileAllVerifiedRendered(t *testing.T) {
	in := Input{
		Title:    "t",
		Findings: []*db.Node{endgameNode(10, "xss")},
		Quality:  map[int64]db.FindingQuality{10: {FindingMeta: db.FindingMeta{Status: "confirmed"}}},
		Verified: []db.VerifiedFindingRow{{FindingID: 7, NodeID: i64p(10), Name: "xss", Severity: "high", Status: "confirmed"}},
	}
	r := Reconcile(in)
	if r.VerifiedCount != 1 || r.ReportedCount != 1 || len(r.Gaps) != 0 {
		t.Fatalf("reconcile = %+v", r)
	}
	md := Markdown(in)
	if strings.Contains(md, "Reconciliation") {
		t.Fatalf("unexpected reconciliation section:\n%s", md)
	}
}

func TestReconcileVerifiedMissingFromReport(t *testing.T) {
	in := Input{
		Title:    "t",
		Findings: []*db.Node{endgameNode(10, "xss")},
		Quality:  map[int64]db.FindingQuality{},
		Verified: []db.VerifiedFindingRow{
			{FindingID: 7, NodeID: i64p(10), Name: "xss", Severity: "high", Status: "confirmed"},
			{FindingID: 8, NodeID: i64p(99), Name: "ssrf-deleted-node", Severity: "critical", Status: "confirmed", VerificationNote: "POE L3 quote ok"},
		},
	}
	r := Reconcile(in)
	if r.VerifiedCount != 2 || r.ReportedCount != 1 || len(r.Gaps) != 1 {
		t.Fatalf("reconcile = %+v", r)
	}
	g := r.Gaps[0]
	if g.FindingID != 8 || g.NodeID == nil || *g.NodeID != 99 || !strings.Contains(g.Reason, "not rendered") {
		t.Fatalf("gap = %+v", g)
	}
	md := Markdown(in)
	for _, want := range []string{
		"## Reconciliation — verified findings missing from this report",
		"Verified standalone findings: 2; rendered in the Findings section: 1; gaps: 1",
		"**ssrf-deleted-node** (finding #8, node #99, severity critical)",
		"verification note: POE L3 quote ok",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in\n%s", want, md)
		}
	}
	if strings.Contains(md, "**xss** (finding #7") {
		t.Errorf("rendered finding listed as gap:\n%s", md)
	}
}

func TestReconcileNullNodeID(t *testing.T) {
	in := Input{
		Title:    "t",
		Findings: []*db.Node{endgameNode(10, "xss")},
		Quality:  map[int64]db.FindingQuality{},
		Verified: []db.VerifiedFindingRow{{FindingID: 5, Name: "orphan", Severity: "medium", Status: "pending"}},
	}
	r := Reconcile(in)
	if len(r.Gaps) != 1 || !strings.Contains(r.Gaps[0].Reason, "node_id is null") {
		t.Fatalf("gaps = %+v", r.Gaps)
	}
	md := Markdown(in)
	if !strings.Contains(md, "Reconciliation") || !strings.Contains(md, "orphan") {
		t.Fatalf("orphan missing from reconciliation:\n%s", md)
	}
}

func TestReconcileTriageRaceSurfacedAsGap(t *testing.T) {
	in := Input{
		Title:    "t",
		Findings: []*db.Node{endgameNode(10, "auth-bypass")},
		Quality:  map[int64]db.FindingQuality{10: {FindingMeta: db.FindingMeta{Status: "false_positive"}}},
		Verified: []db.VerifiedFindingRow{{FindingID: 7, NodeID: i64p(10), Name: "auth-bypass", Severity: "critical", Status: "verified"}},
	}
	r := Reconcile(in)
	if len(r.Gaps) != 1 || !strings.Contains(r.Gaps[0].Reason, "triage status") || r.Gaps[0].Status != "false_positive" {
		t.Fatalf("gaps = %+v", r.Gaps)
	}
	md := Markdown(in)
	if !strings.Contains(md, "triage status") || !strings.Contains(md, "auth-bypass") {
		t.Fatalf("triage race not surfaced:\n%s", md)
	}
}

func TestReconcileClocksNothing(t *testing.T) {
	// Render at a fixed time and yield the same output twice: Reconcile must not
	// inject wall-clock dependent text.
	in := Input{
		Title: "t", GeneratedAt: time.Unix(0, 0).UTC(),
		Findings: []*db.Node{},
		Verified: []db.VerifiedFindingRow{},
	}
	a, b := Markdown(in), Markdown(in)
	if a != b {
		t.Fatal("Markdown output varies for identical inputs")
	}
}
