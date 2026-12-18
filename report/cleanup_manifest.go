// Copyright (C) 2025 Keygraph, Inc. — AGPL-3.0-or-later.
//
// Cleanup manifest + teardown verifier, ported from Cerberos
// cerberos/report/teardown-verifier.ts.
//
// The manifest records every account/resource a task created so the customer
// can verify the engagement was wound down. Entries arrive from task fact
// nodes (type "cleanup_entry"); the verifier probes local listeners (the
// Ligolo-style relay port) and optionally enumerates residual foothold
// sessions through an injectable lister, then writes cleanup_manifest.json.
// The verifier never performs teardown and never dials remote targets beyond
// the configured local probe host/port.
package report

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// CleanupEntry is one created artifact that must be wound down.
type CleanupEntry struct {
	Kind     string `json:"kind"` // account | resource | session | host | other
	Target   string `json:"target"`
	Action   string `json:"action"` // delete | revoke | stop | remove
	Status   string `json:"status"` // done | pending | failed
	Note     string `json:"note,omitempty"`
	Recorded string `json:"recorded_at,omitempty"`
}

// CleanupManifest is the appendix handed to the customer as proof of exit.
type CleanupManifest struct {
	TaskID     string         `json:"task_id,omitempty"`
	WorkflowID string         `json:"workflow_id,omitempty"`
	SessionID  string         `json:"session_id,omitempty"`
	VerifiedAt string         `json:"verified_at,omitempty"`
	Entries    []CleanupEntry `json:"entries"`
	Pending    int            `json:"pending"`
	Sliver     struct {
		LiveSessions int      `json:"live_sessions"`
		Sessions     []string `json:"sessions"`
	} `json:"sliver"`
	Ligolo struct {
		Host           string `json:"host"`
		Port           int    `json:"port"`
		StillListening bool   `json:"still_listening"`
	} `json:"ligolo"`
	OK    bool     `json:"ok"`
	Notes []string `json:"notes"`
}

// CleanupEntriesFromFacts extracts cleanup_entry facts from task nodes.
func CleanupEntriesFromFacts(nodes []*db.Node) []CleanupEntry {
	out := []CleanupEntry{}
	for _, n := range nodes {
		if n == nil || n.Kind != db.KindFact {
			continue
		}
		var payload map[string]any
		if err := json.Unmarshal(n.Payload, &payload); err != nil {
			continue
		}
		if typ, _ := payload["type"].(string); typ != "cleanup_entry" {
			continue
		}
		e := CleanupEntry{
			Kind:   strField(payload, "kind"),
			Target: strField(payload, "target"),
			Action: strField(payload, "action"),
			Status: strField(payload, "status"),
			Note:   strField(payload, "note"),
		}
		if e.Target == "" {
			continue
		}
		if e.Kind == "" {
			e.Kind = "other"
		}
		if e.Status == "" {
			e.Status = "pending"
		}
		out = append(out, e)
	}
	return out
}

func strField(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return strings.TrimSpace(s)
}

// CountPending returns the number of entries not yet marked done.
func CountPending(entries []CleanupEntry) int {
	n := 0
	for _, e := range entries {
		if !strings.EqualFold(strings.TrimSpace(e.Status), "done") {
			n++
		}
	}
	return n
}

// TeardownInput drives VerifyTeardown.
type TeardownInput struct {
	DeliverablesDir string
	TaskID          string
	SessionID       string
	Entries         []CleanupEntry
	// ListSessions returns live foothold sessions ("id@host"). nil => not available.
	ListSessions func() ([]string, error)
	// ProbePort checks whether host:port still accepts TCP. nil => default dial.
	ProbePort  func(host string, port int, timeout time.Duration) bool
	LigoloHost string
	LigoloPort int
	Now        func() time.Time
}

// VerifyTeardown builds and writes <DeliverablesDir>/cleanup_manifest.json.
// It is verification only: it never tears anything down.
func VerifyTeardown(in TeardownInput) (*CleanupManifest, error) {
	if strings.TrimSpace(in.DeliverablesDir) == "" {
		return nil, fmt.Errorf("deliverables dir is required")
	}
	now := time.Now
	if in.Now != nil {
		now = in.Now
	}
	manifest := &CleanupManifest{TaskID: in.TaskID, WorkflowID: in.TaskID, SessionID: in.SessionID,
		Entries: in.Entries, Pending: CountPending(in.Entries), Notes: []string{}}
	if manifest.Entries == nil {
		manifest.Entries = []CleanupEntry{}
	}
	manifest.Sliver.Sessions = []string{}
	if in.ListSessions != nil {
		sessions, err := in.ListSessions()
		if err != nil {
			manifest.Notes = append(manifest.Notes, "session enumeration failed: "+err.Error())
		} else {
			manifest.Sliver.Sessions = append(manifest.Sliver.Sessions, sessions...)
			manifest.Sliver.LiveSessions = len(sessions)
		}
	} else {
		manifest.Notes = append(manifest.Notes, "no session lister configured; cannot enumerate residual foothold sessions")
	}
	host := in.LigoloHost
	if host == "" {
		host = "127.0.0.1"
	}
	port := in.LigoloPort
	if port <= 0 {
		port = 11601
	}
	probe := in.ProbePort
	if probe == nil {
		probe = ProbeTCPPort
	}
	up := probe(host, port, 1500*time.Millisecond)
	manifest.Ligolo.Host, manifest.Ligolo.Port, manifest.Ligolo.StillListening = host, port, up
	if up {
		manifest.Notes = append(manifest.Notes, fmt.Sprintf("relay port %s:%d is still listening", host, port))
	}
	if manifest.Pending > 0 {
		manifest.Notes = append(manifest.Notes, fmt.Sprintf("%d cleanup entr%s still pending", manifest.Pending, plural(manifest.Pending)))
	}
	manifest.VerifiedAt = now().UTC().Format(time.RFC3339)
	manifest.OK = manifest.Sliver.LiveSessions == 0 && !up && manifest.Pending == 0
	if err := os.MkdirAll(in.DeliverablesDir, 0o700); err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(in.DeliverablesDir, "cleanup_manifest.json"), raw, 0o600); err != nil {
		return nil, err
	}
	return manifest, nil
}

func plural(n int) string {
	if n == 1 {
		return "y is"
	}
	return "ies are"
}

// ProbeTCPPort reports whether host:port accepts a TCP connection within timeout.
func ProbeTCPPort(host string, port int, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)), timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// RenderCleanupAppendix renders the cleanup manifest appendix for the Markdown
// report. Returns "" when there are no entries and no manifest.
func RenderCleanupAppendix(m *CleanupManifest) string {
	if m == nil || (len(m.Entries) == 0 && m.Sliver.LiveSessions == 0 && !m.Ligolo.StillListening) {
		return ""
	}
	var b strings.Builder
	b.WriteString("## Cleanup manifest\n\n")
	fmt.Fprintf(&b, "- **Teardown verified**: %v (at %s)\n", m.OK, nz(m.VerifiedAt, "not recorded"))
	fmt.Fprintf(&b, "- **Entries**: %d total, %d pending\n", len(m.Entries), m.Pending)
	fmt.Fprintf(&b, "- **Residual sessions**: %d; relay listening on %s:%d: %v\n\n", m.Sliver.LiveSessions, m.Ligolo.Host, m.Ligolo.Port, m.Ligolo.StillListening)
	if len(m.Entries) > 0 {
		b.WriteString("| Kind | Target | Action | Status | Note |\n|---|---|---|---|---|\n")
		for _, e := range m.Entries {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", mdCell(e.Kind), mdCell(e.Target), mdCell(e.Action), mdCell(e.Status), mdCell(e.Note))
		}
		b.WriteString("\n")
	}
	for _, n := range m.Notes {
		fmt.Fprintf(&b, "- %s\n", n)
	}
	b.WriteString("\n")
	return b.String()
}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

// BuildTaskCleanupManifest assembles a manifest from recorded entries plus an
// optional verification result. Used by the report appendix and the
// /api/tasks/{id}/cleanup-manifest endpoint.
func BuildTaskCleanupManifest(taskID string, entries []CleanupEntry) *CleanupManifest {
	if len(entries) == 0 {
		return nil
	}
	return &CleanupManifest{TaskID: taskID, WorkflowID: taskID, Entries: entries, Pending: CountPending(entries),
		Notes: []string{"appendix from recorded cleanup_entry facts; run teardown verification to probe residual state"}}
}

// CleanupManifestFromFacts builds the report appendix from task facts: recorded
// cleanup_entry facts plus, when present, the latest verified manifest fact
// (type "cleanup_manifest_verified", field "manifest").
func CleanupManifestFromFacts(taskID string, nodes []*db.Node) *CleanupManifest {
	entries := CleanupEntriesFromFacts(nodes)
	var verified *CleanupManifest
	for _, n := range nodes {
		if n == nil || n.Kind != db.KindFact {
			continue
		}
		var payload map[string]json.RawMessage
		if err := json.Unmarshal(n.Payload, &payload); err != nil {
			continue
		}
		var typ string
		_ = json.Unmarshal(payload["type"], &typ)
		if typ != "cleanup_manifest_verified" {
			continue
		}
		var m CleanupManifest
		if raw, ok := payload["manifest"]; ok && json.Unmarshal(raw, &m) == nil {
			verified = &m
		}
	}
	if verified != nil {
		if len(verified.Entries) == 0 {
			verified.Entries = entries
			verified.Pending = CountPending(entries)
		}
		if verified.TaskID == "" {
			verified.TaskID = taskID
		}
		return verified
	}
	return BuildTaskCleanupManifest(taskID, entries)
}
