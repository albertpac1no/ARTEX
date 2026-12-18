package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
	actool "github.com/Autumn-27/norma/tool"
)

// toolCleanupManifest records created accounts/resources as cleanup_entry facts
// (action=record) and runs the local teardown verifier (action=verify), which
// writes cleanup_manifest.json under the task workspace deliverables directory
// and stores the verified manifest as a task fact for the report appendix.
func (s *Server) toolCleanupManifest() actool.CoreTool {
	return wrTool("cleanup_manifest",
		"Cleanup manifest + teardown verifier (Cerberos port). action=record records one created account/resource/test artifact that must be wound down (kind: account|resource|session|host|other; target; action: delete|revoke|stop|remove; status: done|pending|failed; note) so it appears in the report's Cleanup manifest appendix. action=verify probes the local relay port (ligolo_host/ligolo_port, default 127.0.0.1:11601) and any configured foothold session lister, counts pending entries, writes <workspace>/<deliverables_dir>/cleanup_manifest.json and returns the manifest with ok=true only when no residual sessions/relay/pending entries remain. Verification never tears anything down.",
		objSchema(map[string]any{
			"action":           map[string]any{"type": "string", "enum": []any{"record", "verify"}, "description": "record a cleanup entry (default) or verify teardown"},
			"kind":             strParam("account | resource | session | host | other"),
			"target":           strParam("what was created (user id, URL, host:port, path)"),
			"entry_action":     strParam("delete | revoke | stop | remove"),
			"status":           strParam("done | pending | failed (default pending)"),
			"note":             strParam("optional free-text note"),
			"deliverables_dir": strParam("verify only: workspace-relative deliverables directory (default deliverables)"),
			"ligolo_host":      strParam("verify only: relay probe host (default 127.0.0.1)"),
			"ligolo_port":      map[string]any{"type": "integer", "description": "verify only: relay probe port (default 11601)"},
		}),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID <= 0 {
				return actool.Errorf("cleanup_manifest requires a task run context"), nil
			}
			var args struct {
				Action          string `json:"action"`
				Kind            string `json:"kind"`
				Target          string `json:"target"`
				EntryAction     string `json:"entry_action"`
				Status          string `json:"status"`
				Note            string `json:"note"`
				DeliverablesDir string `json:"deliverables_dir"`
				LigoloHost      string `json:"ligolo_host"`
				LigoloPort      int    `json:"ligolo_port"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf("invalid cleanup_manifest arguments: " + err.Error()), nil
			}
			task := s.m.ResolveTask(strconv.FormatInt(ri.TaskID, 10))
			if task == nil {
				return actool.Errorf(fmt.Sprintf("cleanup_manifest: task %d not found", ri.TaskID)), nil
			}
			action := strings.ToLower(strings.TrimSpace(args.Action))
			if action == "" {
				action = "record"
			}
			root := filepath.Join(s.m.dir, "tasks", strconv.FormatInt(ri.TaskID, 10))
			switch action {
			case "record":
				target := strings.TrimSpace(args.Target)
				if target == "" {
					return actool.Errorf("cleanup_manifest: target is required for action=record"), nil
				}
				kind := normalizeCleanupKind(args.Kind)
				entryAction := strings.ToLower(strings.TrimSpace(args.EntryAction))
				if entryAction == "" {
					entryAction = defaultCleanupAction(kind)
				}
				status := strings.ToLower(strings.TrimSpace(args.Status))
				if status == "" {
					status = "pending"
				}
				if status != "done" && status != "pending" && status != "failed" {
					return actool.Errorf("cleanup_manifest: status must be done, pending or failed"), nil
				}
				payload := map[string]any{
					"type": "cleanup_entry", "kind": kind, "target": target, "action": entryAction,
					"status": status, "note": strings.TrimSpace(args.Note),
					"recorded_at": time.Now().UTC().Format(time.RFC3339),
				}
				id, err := task.Store.AddNode(db.KindFact, payload, 0, "confirmed", "cleanup_manifest", nil)
				if err != nil {
					return actool.Errorf("cleanup_manifest: " + err.Error()), nil
				}
				facts, _ := task.Store.ListAllByKind(db.KindFact, 1000)
				entries := report.CleanupEntriesFromFacts(facts)
				return jsonResult(map[string]any{"ok": true, "recorded_node_id": id, "entry": payload, "total_entries": len(entries), "pending": report.CountPending(entries)})
			case "verify":
				if err := os.MkdirAll(root, 0o700); err != nil {
					return actool.Errorf("cleanup_manifest: workspace: " + err.Error()), nil
				}
				delivRel := strings.TrimSpace(args.DeliverablesDir)
				if delivRel == "" {
					delivRel = "deliverables"
				}
				deliverables, err := resolveTaskWorkspacePath(root, delivRel)
				if err != nil {
					return actool.Errorf("cleanup_manifest: deliverables_dir: " + err.Error()), nil
				}
				facts, _ := task.Store.ListAllByKind(db.KindFact, 1000)
				entries := report.CleanupEntriesFromFacts(facts)
				manifest, err := report.VerifyTeardown(report.TeardownInput{
					DeliverablesDir: deliverables, TaskID: strconv.FormatInt(ri.TaskID, 10),
					Entries: entries, ListSessions: s.teardownSessionLister,
					LigoloHost: args.LigoloHost, LigoloPort: args.LigoloPort,
				})
				if err != nil {
					return actool.Errorf("cleanup_manifest: " + err.Error()), nil
				}
				if _, err := task.Store.AddNode(db.KindFact, map[string]any{
					"type": "cleanup_manifest_verified", "manifest": manifest,
					"recorded_at": time.Now().UTC().Format(time.RFC3339),
				}, 0, "confirmed", "cleanup_manifest", nil); err != nil {
					return actool.Errorf("cleanup_manifest: record verified manifest: " + err.Error()), nil
				}
				return jsonResult(map[string]any{
					"ok": manifest.OK, "manifest": manifest,
					"manifest_path": filepath.Join(deliverables, "cleanup_manifest.json"),
					"note":          "verification only; nothing was torn down",
				})
			default:
				return actool.Errorf("cleanup_manifest: action must be record or verify"), nil
			}
		})
}

func normalizeCleanupKind(k string) string {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "account", "resource", "session", "host":
		return strings.ToLower(strings.TrimSpace(k))
	default:
		return "other"
	}
}

func defaultCleanupAction(kind string) string {
	switch kind {
	case "account":
		return "delete"
	case "session":
		return "stop"
	default:
		return "remove"
	}
}

func (s *Server) seedCleanupManifest() error {
	t := s.toolCleanupManifest()
	schema, _ := json.Marshal(t.InputSchema())
	return s.m.pg.SeedTool(t.Name(), t.Description(), schema, json.RawMessage(`["planner","pentest","worker"]`))
}
