package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

func TestReportReconcileHandler(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	task, err := m.CreateTask("reconcile task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()

	// One verified finding linked to a real exploration node -> rendered.
	nodePayload := map[string]any{"vulnclass": "cwe-79", "name": "rendered-xss", "severity": "high", "summary": "s"}
	nodeID, err := task.Store.AddNode(db.KindFinding, nodePayload, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	renderedID, err := m.pg.AddFinding(taskID, nodeID, "cwe-79", "rendered-xss", "high", "s", "e", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetFindingVerification(renderedID, db.VerificationVerified, 3, "ok"); err != nil {
		t.Fatal(err)
	}
	// One verified finding with no exploration node -> reconciliation gap.
	orphanID, err := m.pg.AddFinding(taskID, 0, "cwe-918", "orphan-ssrf", "critical", "s", "e", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetFindingVerification(orphanID, db.VerificationVerified, 4, "orphan note"); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopTestServer(t, s, cancel)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/report/reconcile?task="+task.ID, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("reconcile status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got report.Reconciliation
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v body=%s", err, rec.Body.String())
	}
	if got.VerifiedCount != 2 || got.ReportedCount != 1 || len(got.Gaps) != 1 {
		t.Fatalf("reconcile = %+v", got)
	}
	if got.Gaps[0].FindingID != orphanID || got.Gaps[0].Name != "orphan-ssrf" {
		t.Fatalf("gap = %+v", got.Gaps[0])
	}

	// The Markdown report carries the reconciliation section for the orphan.
	req = httptest.NewRequest(http.MethodGet, "/api/report?task="+task.ID, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("report status=%d body=%s", rec.Code, rec.Body.String())
	}
	md := rec.Body.String()
	if !strings.Contains(md, "## Reconciliation — verified findings missing from this report") || !strings.Contains(md, "orphan-ssrf") {
		t.Fatalf("reconciliation section missing:\n%s", md)
	}
	if !strings.Contains(md, "rendered-xss") {
		t.Fatalf("rendered finding missing:\n%s", md)
	}

	// Auth required.
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/report/reconcile?task="+task.ID, nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth status=%d", rec.Code)
	}
}
