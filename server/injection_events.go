package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// installInjectionSink wires the agent-package detector into the audit table.
func installInjectionSink(pg *db.DB) {
	if pg == nil {
		return
	}
	agent.SetInjectionSink(func(ctx context.Context, source string, f agent.InjectionFinding, rawSHA string, rawLen int) {
		ri := agent.RunInfoFrom(ctx)
		if ri.TaskID == 0 && ri.SessionID == "" {
			return // no run attribution: nothing to attach the audit row to
		}
		cats, _ := json.Marshal(f.Categories)
		matches, _ := json.Marshal(f.Matches)
		ev := &db.PromptInjectionEvent{
			TaskID: ri.TaskID, ExplorationID: ri.ExplorationID, IntentID: ri.IntentID, SessionID: ri.SessionID,
			SourceKind: "tool_result", SourceRef: cutText(source, 256), Risk: f.Risk,
			Categories: cats, Matches: matches, MatchCount: f.MatchCount, Action: "tagged", RawSHA256: rawSHA,
		}
		if len(source) > 15 && source[:15] == "derived_field:" {
			ev.SourceKind = "derived_field"
			ev.Action = "neutralized"
		} else {
			ev.Tool = source
		}
		if err := pg.InsertPromptInjectionEvent(ev); err != nil {
			log.Printf("[injection] audit insert: %v", err)
		}
	})
}

// injectionTaggedTool scans every tool result for prompt-injection patterns and
// appends the code-owned warning banner when one is found. The hostile text is
// neither altered nor echoed in the banner; it stays available as evidence.
type injectionTaggedTool struct {
	actool.CoreTool
	toolKey string
}

// AcceptsRawInput forwards the wrapped tool's opt-out of the harness schema check.
func (t *injectionTaggedTool) AcceptsRawInput() bool {
	r, ok := t.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}

func (t *injectionTaggedTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	res, err := t.CoreTool.Call(ctx, in, tc)
	if err != nil {
		return res, err
	}
	text := res.Flatten()
	if text == "" {
		return res, err
	}
	f := agent.ScanAndReport(ctx, t.toolKey, text)
	if f.Detected {
		res.Content = append(res.Content, llm.TextBlock(agent.InjectionWarningBanner))
	}
	return res, err
}

// getTaskInjectionEvents serves GET /api/tasks/{id}/injection-events.
func (s *Server) getTaskInjectionEvents(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	events, err := s.m.pg.ListPromptInjectionEvents(id, limit)
	if err != nil {
		writeErr(w, 500, "failed to load injection events")
		return
	}
	writeJSON(w, 200, map[string]any{"events": events})
}

func cutText(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
