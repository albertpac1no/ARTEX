package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// toolBindOOBEvidence links an observed DNSLog/Interactsh callback (a live
// allocation of the finding's task, or the recorded dnslog OOB fact) to a
// standalone finding as supporting evidence. Binding never changes the
// finding's verification status: a finding still needs bound traffic/quote to
// become "verified"; OOB evidence is corroboration.
func (s *Server) toolBindOOBEvidence() actool.CoreTool {
	return wrTool("bind_oob_evidence",
		"Bind an observed out-of-band callback (DNSLog/Interactsh) to a standalone finding as supporting evidence. finding_id is the standalone finding record ID (from list_task_findings / get_task_node_detail), not an exploration node ID. Pass allocation_id of a live dnslog allocation of the same task, or fact_id of the recorded dnslog OOB fact (works after the allocation expired or ARTEX restarted). The callback must belong to the finding's task. Binding renders an 'OOB evidence' line in the report and does not change verification status by itself: a finding still needs bound proof traffic to be verified. Duplicate bindings are idempotent. Never bind a callback you did not observe.",
		objSchema(map[string]any{
			"finding_id":    strParam("standalone finding record ID"),
			"allocation_id": strParam("optional: DNSLog allocation id returned by dnslog create (live, same task)"),
			"fact_id":       strParam("optional: exploration node id of the recorded dnslog OOB fact (source=dnslog)"),
			"note":          strParam("optional: what the callback proves and where it was injected (max 1000 chars)"),
		}, "finding_id"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				FindingID    json.RawMessage `json:"finding_id"`
				AllocationID string          `json:"allocation_id"`
				FactID       json.RawMessage `json:"fact_id"`
				Note         string          `json:"note"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf("invalid bind_oob_evidence arguments: " + err.Error()), nil
			}
			findingID := parseProfileID(args.FindingID)
			if findingID <= 0 {
				return actool.Errorf("finding_id is required and must be the standalone finding record ID"), nil
			}
			if err := s.agentFindingTrafficAccess(ctx, findingID, true); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			f, err := s.m.pg.GetFinding(findingID)
			if err != nil {
				return actool.Errorf("load finding: " + err.Error()), nil
			}
			if f == nil || f.TaskID == nil || *f.TaskID <= 0 {
				return actool.Errorf(fmt.Sprintf("finding %d has no task context to verify the callback against", findingID)), nil
			}
			taskID := *f.TaskID
			allocID := strings.TrimSpace(args.AllocationID)
			factID := parseProfileID(args.FactID)
			if allocID == "" && factID <= 0 {
				return actool.Errorf("provide allocation_id (live dnslog allocation of this task) or fact_id (recorded dnslog OOB fact)"), nil
			}
			note := sanitizeDNSLogAttrField(args.Note)
			if len([]rune(args.Note)) > 1000 {
				note = truncateDNSLogUTF8(note, 1000)
			}
			ev := db.FindingOOBEvidence{FindingID: findingID, TaskID: taskID, AllocationID: allocID, Note: note}
			if factID > 0 {
				task := s.m.ResolveTask(fmt.Sprintf("%d", taskID))
				if task == nil || task.Store == nil {
					return actool.Errorf(fmt.Sprintf("finding task %d is not loaded; cannot verify fact_id", taskID)), nil
				}
				node, err := task.Store.GetNode(factID)
				if err != nil {
					return actool.Errorf("load fact: " + err.Error()), nil
				}
				if node == nil || node.Kind != db.KindFact || node.Origin != "dnslog" {
					return actool.Errorf(fmt.Sprintf("fact_id=%d is not a recorded dnslog OOB fact of this task", factID)), nil
				}
				var payload struct {
					AllocationID string              `json:"allocation_id"`
					Domain       string              `json:"domain"`
					Interactions []dnslogParsedEvent `json:"interactions"`
				}
				if err := json.Unmarshal(node.Payload, &payload); err != nil {
					return actool.Errorf("unreadable dnslog OOB fact payload"), nil
				}
				if ev.AllocationID == "" {
					ev.AllocationID = payload.AllocationID
				} else if payload.AllocationID != "" && payload.AllocationID != ev.AllocationID {
					return actool.Errorf(fmt.Sprintf("fact_id=%d belongs to allocation %s, not %s", factID, payload.AllocationID, ev.AllocationID)), nil
				}
				ev.Host = payload.Domain
				if len(payload.Interactions) > 0 {
					ev.Protocol = payload.Interactions[0].Protocol
					if ts := strings.TrimSpace(payload.Interactions[0].Timestamp); ts != "" {
						if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
							ev.ObservedAt = &t
						} else if t, err := time.Parse(time.RFC3339, ts); err == nil {
							ev.ObservedAt = &t
						}
					}
				}
				id := factID
				ev.FactID = &id
			}
			if ev.AllocationID == "" {
				return actool.Errorf("could not determine the allocation id for this callback; pass allocation_id"), nil
			}
			// Verify the allocation belongs to the finding's task (live handle)
			// and fill host/protocol when the fact did not carry them.
			owner := fmt.Sprintf("task:%d", taskID)
			if h, ok := s.dnslogService.LookupAllocation(owner, ev.AllocationID); ok {
				if ev.Host == "" {
					ev.Host = h.Domain
				}
			} else if factID <= 0 {
				return actool.Errorf(fmt.Sprintf("allocation_id=%s is not a live DNSLog allocation of task %d (expired/restarted?); pass the recorded fact_id instead", ev.AllocationID, taskID)), nil
			}
			ev.Host = sanitizeDNSLogAttrField(ev.Host)
			ev.Protocol = sanitizeDNSLogAttrField(ev.Protocol)
			if ev.Host == "" {
				return actool.Errorf("could not determine the callback host; pass fact_id of the recorded dnslog OOB fact"), nil
			}
			ev.AllocationID = sanitizeDNSLogAttrField(ev.AllocationID)
			saved, created, err := s.m.pg.AddFindingOOBEvidence(ctx, ev)
			if err != nil {
				return actool.Errorf("bind OOB evidence: " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"bound":         true,
				"created":       created,
				"already_bound": !created,
				"id":            saved.ID,
				"finding_id":    saved.FindingID,
				"allocation_id": saved.AllocationID,
				"host":          saved.Host,
				"protocol":      saved.Protocol,
				"note":          saved.Note,
				"verification":  "supporting evidence only; verification status unchanged",
			})
		})
}

// seedFindingOOB registers bind_oob_evidence with default agent bindings.
func (s *Server) seedFindingOOB() error {
	t := s.toolBindOOBEvidence()
	schema, _ := json.Marshal(t.InputSchema())
	return s.m.pg.SeedTool(t.Name(), t.Description(), schema, json.RawMessage(`["worker","planner","pentest","assistant"]`))
}
