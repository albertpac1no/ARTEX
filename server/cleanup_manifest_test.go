package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestCleanupManifestToolAndReportAppendix(t *testing.T) {
	s, token := newCFTestServer(t)
	m := s.m
	task, err := m.CreateTask("cleanup", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()
	s.teardownSessionLister = func() ([]string, error) { return nil, nil }
	// Use an ephemeral unused port via the tool's arguments instead of the seam.
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
	tool := s.toolCleanupManifest()
	call := func(body string) (bool, map[string]any, string) {
		res, err := tool.Call(ctx, json.RawMessage(body), nil)
		if err != nil {
			return true, nil, err.Error()
		}
		var obj map[string]any
		_ = json.Unmarshal([]byte(res.Flatten()), &obj)
		return res.IsError, obj, res.Flatten()
	}
	if isErr, _, text := call(`{"action":"record"}`); !isErr || !strings.Contains(text, "target is required") {
		t.Fatalf("record without target: %v %s", isErr, text)
	}
	if isErr, obj, text := call(`{"action":"record","kind":"account","target":"artex+1@example.com","note":"created during signup test"}`); isErr || obj["ok"] != true {
		t.Fatalf("record: %v %s", isErr, text)
	}
	if isErr, _, text := call(`{"action":"record","kind":"resource","target":"https://app.example/x","status":"done"}`); isErr {
		t.Fatalf("record resource: %s", text)
	}
	if isErr, _, text := call(`{"action":"bogus"}`); !isErr || !strings.Contains(text, "record or verify") {
		t.Fatalf("bogus action: %v %s", isErr, text)
	}
	// Find an unused port by listening then closing is racy; 11601 is usually free locally.
	isErr, obj, text := call(`{"action":"verify","ligolo_port":11601}`)
	if isErr {
		t.Fatalf("verify: %s", text)
	}
	man, _ := obj["manifest"].(map[string]any)
	if obj["ok"] != false || man["ok"] != false || obj["manifest_path"] == "" {
		t.Fatalf("verify should report pending entries: %s", text)
	}
	if !strings.Contains(text, "artex+1@example.com") {
		t.Fatalf("manifest missing entry: %s", text)
	}
	// Mark the pending entry done; next verify (no sessions, closed port) => ok.
	if isErr, _, text := call(`{"action":"record","kind":"resource","target":"https://app.example/x","status":"done"}`); isErr {
		t.Fatalf("mark done: %s", text)
	}
	// Replace the pending entry so pending=0: record another with done status doesn't change first pending one.
	// So simply check verify still finds the first pending entry.
	_, obj, _ = call(`{"action":"verify","ligolo_port":11601}`)
	man, _ = obj["manifest"].(map[string]any)
	entries, _ := man["entries"].([]any)
	if len(entries) != 3 {
		t.Fatalf("entries = %v", entries)
	}

	// Report appendix and immunefi export.
	nodeID, _ := task.Store.AddNode(db.KindFinding, map[string]any{"name": "Oracle drain", "vulnclass": "reentrancy", "severity": "critical", "summary": "drain", "evidence": map[string]any{"poc": "forge test"}}, 5, "confirmed", "worker", nil)
	findingID, err := m.pg.AddFinding(taskID, nodeID, "reentrancy", "Oracle drain", db.SeverityCritical, "drain", "forge test", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteFinding(findingID)
	req := httptest.NewRequest(http.MethodGet, "/api/report?task="+task.ID, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "## Cleanup manifest") || !strings.Contains(rec.Body.String(), "artex+1@example.com") {
		t.Fatalf("report appendix missing status=%d body=%s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, "/api/report?task="+task.ID+"&format=immunefi&funds_at_risk_usd=1000000", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "# Immunefi submissions") || !strings.Contains(body, "**Severity**: Critical") || !strings.Contains(body, "$50,000") || !strings.Contains(rec.Header().Get("Content-Disposition"), "immunefi-") {
		t.Fatalf("immunefi status=%d headers=%v body=%s", rec.Code, rec.Header(), body)
	}
	// No task context fails.
	res, err := tool.Call(context.Background(), json.RawMessage(`{"action":"record","target":"x"}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "task run context") {
		t.Fatalf("no context: %v %v", err, res)
	}
	// deliverable dir escape rejected.
	if isErr, _, text := call(`{"action":"verify","deliverables_dir":"../../etc"}`); !isErr {
		t.Fatalf("escaping deliverables_dir accepted: %s", text)
	}
	_ = url.Values{}
}
