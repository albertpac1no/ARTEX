package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func TestDNSLogTagHostAndUniqueness(t *testing.T) {
	stub, cfg := newEncryptedDNSLogStub(t)
	var svc dnslogService
	ctx := t.Context()

	alloc, err := svc.CreateWithAttribution(ctx, "task:42", cfg, dnslogAttribution{TaskID: 42, Tag: "SSRF-1"})
	if err != nil {
		t.Fatal(err)
	}
	if alloc.Tag != "ssrf-1" || !strings.HasPrefix(alloc.Domain, "ssrf-1.") || !strings.HasSuffix(alloc.Domain, ".callbacks.example") {
		t.Fatalf("tagged allocation = %+v", alloc)
	}
	// Unique per owner: another allocation on the same task with the same tag is refused.
	if _, err := svc.CreateWithAttribution(ctx, "task:42", cfg, dnslogAttribution{TaskID: 42, Tag: "ssrf-1"}); err == nil || !strings.Contains(err.Error(), "already in use") {
		t.Fatalf("duplicate tag err = %v", err)
	}
	// Another owner may use the same tag.
	if other, err := svc.CreateWithAttribution(ctx, "task:43", cfg, dnslogAttribution{TaskID: 43, Tag: "ssrf-1"}); err != nil || other.Tag != "ssrf-1" {
		t.Fatalf("other owner tag = %+v err=%v", other, err)
	}
	// Invalid tags rejected.
	for _, bad := range []string{"bad_tag", "UPPER space", strings.Repeat("a", 33), "---", "a.b"} {
		if _, err := svc.CreateWithAttribution(ctx, "task:44", cfg, dnslogAttribution{TaskID: 44, Tag: bad}); err == nil {
			t.Errorf("tag %q accepted", bad)
		}
	}
	// Untagged allocations keep the plain host and no Tag field.
	plain, err := svc.CreateWithAttribution(ctx, "task:42", cfg, dnslogAttribution{TaskID: 42})
	if err != nil || plain.Tag != "" || strings.HasPrefix(plain.Domain, "ssrf-1.") {
		t.Fatalf("plain allocation = %+v err=%v", plain, err)
	}

	// Poll filtering: interactions to the tagged host (unique-id = tag, base
	// label, or full-id starting with the tag) reach the allocation; a foreign
	// allocation's interaction is dropped.
	baseLabel := strings.SplitN(alloc.Domain, ".", 2)[1]
	baseLabel = strings.SplitN(baseLabel, ".", 2)[0]
	stub.enqueue(alloc.ID, map[string]any{"protocol": "dns", "unique-id": "ssrf-1", "remote-address": "198.51.100.1", "timestamp": "2026-12-14T18:00:00Z"})
	stub.enqueue(alloc.ID, map[string]any{"protocol": "dns", "unique-id": baseLabel, "q-type": "A", "remote-address": "198.51.100.2"})
	stub.enqueue(alloc.ID, map[string]any{"protocol": "http", "unique-id": "x", "full-id": "ssrf-1.cb.callbacks.example", "raw-request": "GET / HTTP/1.1"})
	stub.enqueue(alloc.ID, map[string]any{"protocol": "dns", "unique-id": "foreign-uid", "full-id": "other.callbacks.example"})
	events, err := svc.Poll(ctx, "task:42", alloc.ID, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 {
		t.Fatalf("poll events = %d, want 3 (%s)", len(events), string(func() []byte { b, _ := json.Marshal(events); return b }()))
	}
	// The plain allocation ignores a callback addressed to the tagged host only.
	stub.enqueue(plain.ID, map[string]any{"protocol": "dns", "unique-id": "other-uid"})
	plainEvents, err := svc.Poll(ctx, "task:42", plain.ID, cfg)
	if err != nil || len(plainEvents) != 0 {
		t.Fatalf("plain poll = %d err=%v", len(plainEvents), err)
	}
	// handle carries the tag and the tagged host.
	h, ok := svc.LookupAllocation("task:42", alloc.ID)
	if !ok || h.Tag != "ssrf-1" || h.Domain != alloc.Domain {
		t.Fatalf("lookup handle = %+v ok=%v", h, ok)
	}
	if _, ok := svc.LookupAllocation("task:43", alloc.ID); ok {
		t.Fatal("cross-owner lookup succeeded")
	}
}

func TestDNSLogToolCreateWithTag(t *testing.T) {
	t.Setenv("ARTEX_DNSLOG_ALLOW_LOCAL", "1")
	stub, cfg := newEncryptedDNSLogStub(t)
	s, _ := newCFTestServer(t)
	old, had, err := s.m.pg.GetSetting(settingDNSLog)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(cfg)
	if err := s.m.pg.SetSetting(settingDNSLog, string(raw)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			_ = s.m.pg.SetSetting(settingDNSLog, old)
		} else {
			_, _ = s.m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingDNSLog)
		}
	})
	_ = stub
	tool := s.dnslogTool()
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 42})
	res, err := tool.Call(ctx, json.RawMessage(`{"action":"create","tag":"xxe-login","payload_class":"xxe"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("create with tag failed: %v %s", err, res.Flatten())
	}
	var alloc struct{ ID, Domain, Tag string }
	if err := json.Unmarshal([]byte(res.Flatten()), &alloc); err != nil || alloc.Tag != "xxe-login" || !strings.HasPrefix(alloc.Domain, "xxe-login.") {
		t.Fatalf("allocation = %s", res.Flatten())
	}
	res, err = tool.Call(ctx, json.RawMessage(`{"action":"create","tag":"xxe-login"}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "already in use") {
		t.Fatalf("duplicate tag not refused: %v %s", err, res.Flatten())
	}
	res, err = tool.Call(ctx, json.RawMessage(`{"action":"create","tag":"bad tag!"}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("invalid tag accepted: %v %s", err, res.Flatten())
	}
}
