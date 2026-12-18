package server

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestBindOOBEvidenceTool(t *testing.T) {
	t.Setenv("ARTEX_DNSLOG_ALLOW_LOCAL", "1")
	stub, cfg := newEncryptedDNSLogStub(t)
	_ = stub
	s, _ := newCFTestServer(t)
	m := s.m

	task, err := m.CreateTask("oob evidence", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()
	nodeID, err := task.Store.AddNode(db.KindFinding, map[string]any{"summary": "blind ssrf", "vulnclass": "ssrf"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := m.pg.AddFinding(taskID, nodeID, "ssrf", "Blind SSRF", db.SeverityHigh, "blind ssrf", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteFinding(findingID)

	// Other task + finding for cross-task checks.
	otherTask, err := m.CreateTask("other", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	otherTaskID, _ := strconv.ParseInt(otherTask.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(otherTaskID) }()
	otherNode, _ := otherTask.Store.AddNode(db.KindFinding, map[string]any{"summary": "other"}, 5, "confirmed", "worker", nil)
	otherFinding, err := m.pg.AddFinding(otherTaskID, otherNode, "ssrf", "Other", db.SeverityLow, "other", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteFinding(otherFinding)

	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
	tool := s.toolBindOOBEvidence()
	call := func(c context.Context, body string) (actoolResult, error) {
		res, err := tool.Call(c, json.RawMessage(body), nil)
		return actoolResult{res.IsError, res.Flatten()}, err
	}

	// Missing identifiers.
	if r, _ := call(ctx, `{"finding_id":`+strconv.FormatInt(findingID, 10)+`}`); !r.isError || !strings.Contains(r.text, "allocation_id") {
		t.Fatalf("missing ids: %+v", r)
	}
	// Unknown finding id.
	if r, _ := call(ctx, `{"finding_id":999999,"allocation_id":"x"}`); !r.isError {
		t.Fatalf("unknown finding accepted: %+v", r)
	}
	// A live allocation owned by the finding's task.
	alloc, err := s.dnslogService.CreateWithAttribution(ctx, "task:"+strconv.FormatInt(taskID, 10), cfg, dnslogAttribution{TaskID: taskID, Tag: "ssrf-1", PayloadClass: "ssrf"})
	if err != nil {
		t.Fatal(err)
	}
	body := `{"finding_id":` + strconv.FormatInt(findingID, 10) + `,"allocation_id":"` + alloc.ID + `","note":"callback from avatar fetch"}`
	r, err := call(ctx, body)
	if err != nil || r.isError || !strings.Contains(r.text, `"bound":true`) || !strings.Contains(r.text, `"created":true`) {
		t.Fatalf("bind live allocation: err=%v %+v", err, r)
	}
	if !strings.Contains(r.text, alloc.Domain) || !strings.Contains(r.text, `"allocation_id":"`+alloc.ID+`"`) {
		t.Fatalf("bind result lacks host/allocation: %+v", r)
	}
	// Duplicate is idempotent.
	r, _ = call(ctx, body)
	if r.isError || !strings.Contains(r.text, `"already_bound":true`) {
		t.Fatalf("duplicate bind: %+v", r)
	}
	rows, err := m.pg.ListFindingOOBEvidence(findingID)
	if err != nil || len(rows) != 1 || rows[0].Host != alloc.Domain || rows[0].AllocationID != alloc.ID || rows[0].Note != "callback from avatar fetch" {
		t.Fatalf("stored evidence = %+v err=%v", rows, err)
	}
	byNode, err := m.pg.FindingOOBEvidenceByNodeID(taskID)
	if err != nil || len(byNode[nodeID]) != 1 {
		t.Fatalf("by node = %+v err=%v", byNode, err)
	}

	// The live allocation of the OTHER task cannot be bound from this task's call context,
	// and binding from the other task's context is refused for this finding.
	otherCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: otherTaskID})
	if r, _ := call(otherCtx, `{"finding_id":`+strconv.FormatInt(findingID, 10)+`,"allocation_id":"`+alloc.ID+`"}`); !r.isError {
		t.Fatalf("foreign finding bind allowed: %+v", r)
	}
	// A second finding of the same task may bind the same allocation? It is not a live
	// allocation of its task when the owner differs — simulate by a fake allocation id.
	if r, _ := call(ctx, `{"finding_id":`+strconv.FormatInt(findingID, 10)+`,"allocation_id":"does-not-exist"}`); !r.isError || !strings.Contains(r.text, "not a live DNSLog allocation") {
		t.Fatalf("unknown allocation: %+v", r)
	}
	// Owner task mismatch: an allocation owned by another task, passed as fact-less id.
	otherAlloc, err := s.dnslogService.CreateWithAttribution(otherCtx, "task:"+strconv.FormatInt(otherTaskID, 10), cfg, dnslogAttribution{TaskID: otherTaskID})
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := call(ctx, `{"finding_id":`+strconv.FormatInt(findingID, 10)+`,"allocation_id":"`+otherAlloc.ID+`"}`); !r.isError {
		t.Fatalf("foreign allocation bind allowed: %+v", r)
	}

	// Binding via a recorded dnslog OOB fact works even when the allocation is not live.
	ts := time.Now().UTC().Format(time.RFC3339)
	factNode, err := task.Store.AddNode(db.KindFact, map[string]any{
		"summary":       "OOB DNSLog callback (dns, 1 hit(s)) on " + alloc.Domain,
		"allocation_id": alloc.ID,
		"domain":        alloc.Domain,
		"interactions":  []map[string]any{{"protocol": "dns", "timestamp": ts, "unique_id": "ssrf-1"}},
	}, 0, "confirmed", "dnslog", nil)
	if err != nil {
		t.Fatal(err)
	}
	// A non-dnslog fact is refused.
	plainFact, _ := task.Store.AddNode(db.KindFact, map[string]any{"summary": "plain"}, 0, "confirmed", "worker", nil)
	if r, _ := call(ctx, `{"finding_id":`+strconv.FormatInt(findingID, 10)+`,"fact_id":`+strconv.FormatInt(plainFact, 10)+`}`); !r.isError || !strings.Contains(r.text, "not a recorded dnslog OOB fact") {
		t.Fatalf("plain fact accepted: %+v", r)
	}
	// Close the allocation so only the fact can resolve the callback.
	s.dnslogService.Close(ctx, "task:"+strconv.FormatInt(taskID, 10), alloc.ID, cfg)
	r, err = call(ctx, `{"finding_id":`+strconv.FormatInt(findingID, 10)+`,"fact_id":`+strconv.FormatInt(factNode, 10)+`,"note":"after expiry"}`)
	if err != nil || r.isError || !strings.Contains(r.text, `"bound":true`) {
		t.Fatalf("bind via fact: err=%v %+v", err, r)
	}
	rows, _ = m.pg.ListFindingOOBEvidence(findingID)
	if len(rows) != 1 {
		t.Fatalf("fact bind should dedupe to the same (finding, allocation, host): %+v", rows)
	}
	if rows[0].FactID == nil || *rows[0].FactID != factNode || rows[0].ObservedAt == nil {
		t.Fatalf("fact row missing metadata: %+v", rows[0])
	}
}

type actoolResult struct {
	isError bool
	text    string
}
