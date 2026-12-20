package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// Phase 5: verifier/reporter separation. The verifier is a built-in agent that
// is woken by report_finding, reads recorded evidence only, and records a
// structured assessment. The reporter is woken only for a confirmed assessment,
// once per (finding_id, evidence_version).

const verifierToolCallMessage = "A vulnerability was just registered via report_finding. Verify it independently. Read finding_id (the standalone finding record ID) and finding_node_id (the exploration node node ID) and task_id from the returned JSON, " +
	"read the recorded evidence with get_task_node_detail and get_finding_traffic (note the evidence_version), answer the seven-question gate, " +
	"then call submit_verification_assessment exactly once with the outcome and stop."

const (
	VerifierAgentKey     = "verifier"
	verifierSeedFlag     = "verifier_agent_seed_v1"
	submitAssessmentTool = "submit_verification_assessment"
)

// verifierAllowedTools is a runtime allowlist applied on top of the DB bindings
// (findingWorkflowTools): the verifier can read recorded evidence and submit its
// assessment, nothing else — no shell, no file writes, no finding/report writes.
var verifierAllowedTools = map[string]bool{
	submitAssessmentTool:        true,
	"get_task_node_detail":      true,
	"list_task_findings":        true,
	"list_findings":             true,
	"get_finding_traffic":       true,
	"traffic_get":               true,
	"traffic_search":            true,
	"get_task_worker_trace":     true,
	"list_task_worker_traces":   true,
	"search_task_worker_traces": true,
	"get_task_graph":            true,
	"Skill":                     true,
	"search_skills":             true,
	"TodoWrite":                 true,
	"ask_operator":              true,
}

// toolSubmitVerificationAssessment is the verifier's only write.
func (s *Server) toolSubmitVerificationAssessment() actool.CoreTool {
	return wrTool(submitAssessmentTool,
		"Record the independent verification assessment of one registered vulnerability. Call exactly once per finding after reading its recorded evidence. outcome is confirmed|refuted|inconclusive|blocked. A confirmed outcome is downgraded by the server unless poe_level is 3 or 4 and every quote appears verbatim in a bound proof/verification response body.",
		objSchema(map[string]any{
			"finding_id":           map[string]any{"type": "integer", "description": "standalone finding record ID (the JSON finding_id from report_finding), not the exploration node ID"},
			"evidence_version":     map[string]any{"type": "integer", "description": "evidence version read from get_finding_traffic; omit when there are no bindings"},
			"outcome":              map[string]any{"type": "string", "enum": []any{"confirmed", "refuted", "inconclusive", "blocked"}},
			"seven_questions":      map[string]any{"type": "object", "description": "answers keyed by question number (q1..q7), each a short answer citing the evidence", "additionalProperties": map[string]any{"type": "string"}},
			"counterevidence":      strParam("what you checked that could refute the claim and what it showed"),
			"confidence":           map[string]any{"type": "integer", "minimum": 0, "maximum": 100},
			"confidence_rationale": strParam("why this confidence"),
			"cvss_vector":          strParam("CVSS 3.1 vector when confirmed (e.g. AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N); otherwise omit"),
			"poe_level":            map[string]any{"type": "integer", "description": "proof-of-exploitation level 0-4 you assess (1 error/timing variation, 2 structural manipulation, 3 actual data extracted, 4 critical impact)"},
			"evidence_quotes":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "exact lines copied from bound proof/verification response bodies"},
			"positive_traffic_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "binding ids of the successful (proof) requests"},
			"negative_traffic_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "binding ids of the negative-control requests"},
			"success_pattern":      strParam("what distinguishes a successful response"),
			"negative_pattern":     strParam("what the negative control returned and why it differs"),
			"residual_uncertainty": strParam("what remains unknown"),
		}, "finding_id", "outcome", "seven_questions", "confidence", "confidence_rationale"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			if ri := agent.RunInfoFrom(ctx); ri.AgentKey != "" && ri.AgentKey != VerifierAgentKey {
				return actool.Errorf("submit_verification_assessment is restricted to the verifier agent"), nil
			}
			var a struct {
				FindingID       json.RawMessage   `json:"finding_id"`
				EvidenceVersion *int64            `json:"evidence_version"`
				Outcome         string            `json:"outcome"`
				SevenQuestions  map[string]string `json:"seven_questions"`
				Counterevidence string            `json:"counterevidence"`
				Confidence      int               `json:"confidence"`
				Rationale       string            `json:"confidence_rationale"`
				CVSSVector      string            `json:"cvss_vector"`
				PoE             int               `json:"poe_level"`
				Quotes          []string          `json:"evidence_quotes"`
				Positive        []string          `json:"positive_traffic_ids"`
				Negative        []string          `json:"negative_traffic_ids"`
				SuccessPattern  string            `json:"success_pattern"`
				NegativePattern string            `json:"negative_pattern"`
				Residual        string            `json:"residual_uncertainty"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if !db.ValidAssessmentOutcome(a.Outcome) {
				return actool.Errorf("outcome must be confirmed, refuted, inconclusive or blocked"), nil
			}
			findingID := parseProfileID(a.FindingID)
			if findingID <= 0 {
				return actool.Errorf("finding_id must be the standalone finding record ID"), nil
			}
			f, err := s.m.pg.GetFinding(findingID)
			if err != nil || f == nil {
				return actool.Errorf("no vulnerability record found for that finding_id"), nil
			}
			if err := s.findingReportWritableByCaller(ctx, f); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.Confidence < 0 || a.Confidence > 100 {
				return actool.Errorf("confidence must be 0-100"), nil
			}
			if a.PoE < 0 || a.PoE > 4 {
				return actool.Errorf("poe_level must be 0-4"), nil
			}
			ev := int64(0)
			if a.EvidenceVersion != nil {
				ev = *a.EvidenceVersion
			} else if f.EvidenceVersion > 0 {
				ev = f.EvidenceVersion
			}
			if ev != f.EvidenceVersion {
				return actool.Errorf(fmt.Sprintf("evidence_version %d does not match the current version %d; reread get_finding_traffic and assess the new evidence", ev, f.EvidenceVersion)), nil
			}
			// Mechanical check, independent of the model's stated outcome: a
			// confirmed verdict needs POE >= 3 and a verbatim quote in bound proof.
			status, note := s.assessFindingVerification(ctx, findingID, a.PoE, a.Quotes)
			outcome, severity := a.Outcome, ""
			score := 0.0
			if outcome == db.AssessmentConfirmed {
				// The mechanical check can only withhold confirmation; it never
				// refutes a claim (that is the verifier's explicit verdict).
				if status != db.VerificationVerified {
					outcome = db.AssessmentInconclusive
					note = "confirmed claim downgraded by the mechanical proof check: " + note
				}
			}
			if a.CVSSVector != "" {
				if score, ok := ParseCVSS31(a.CVSSVector); ok && outcome == db.AssessmentConfirmed {
					severity = CVSSSeverityName(score)
				} else {
					a.CVSSVector = ""
				}
			}
			questions, _ := json.Marshal(a.SevenQuestions)
			positive, _ := json.Marshal(nonEmpty(a.Positive))
			negative, _ := json.Marshal(nonEmpty(a.Negative))
			taskID := int64(0)
			if f.TaskID != nil {
				taskID = *f.TaskID
			}
			assess, err := s.m.pg.InsertFindingAssessment(&db.FindingAssessment{
				TaskID: taskID, FindingID: findingID, EvidenceVersion: ev, Outcome: outcome,
				SevenQuestions: questions, Counterevidence: a.Counterevidence, Confidence: a.Confidence,
				ConfidenceRationale: a.Rationale, CVSSVector: a.CVSSVector, CVSSScore: score,
				SeverityRecommended: severity, PositiveTrafficIDs: positive, NegativeTrafficIDs: negative,
				SuccessPattern: a.SuccessPattern, NegativePattern: a.NegativePattern, ResidualUncertainty: a.Residual,
				VerifierAgent: VerifierAgentKey,
			})
			if err != nil {
				return actool.Errorf("assessment not recorded: " + err.Error()), nil
			}
			// The assessment is the authoritative verification state.
			verStatus := db.VerificationUnverified
			switch outcome {
			case db.AssessmentConfirmed:
				verStatus = db.VerificationVerified
			case db.AssessmentRefuted:
				verStatus = db.VerificationFalsePositive
			case db.AssessmentInconclusive, db.AssessmentBlocked:
				verStatus = db.VerificationUnverified
			}
			if outcome == db.AssessmentBlocked {
				verStatus = db.VerificationBlocked
			}
			_ = s.m.pg.SetFindingVerification(findingID, verStatus, a.PoE, note)
			s.m.pg.FinishVerificationJob(findingID, ev, "done", "")
			reported := false
			if outcome == db.AssessmentConfirmed {
				if fresh, err := s.m.pg.EnqueueReportRequest(taskID, findingID, ev, assess.ID); err == nil && fresh {
					s.startReporterForAssessment(taskID, findingID, nodeIDOf(f), ev)
					reported = true
				}
			}
			msg := fmt.Sprintf("assessment %d recorded: %s (mechanical check: %s)", assess.ID, outcome, status)
			if outcome != a.Outcome {
				msg += fmt.Sprintf(" [requested %s]", a.Outcome)
			}
			if reported {
				msg += "; report writer notified"
			}
			return actool.Text(msg), nil
		})
}

func nonEmpty(in []string) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

// startReporterForAssessment wakes the reporter for one confirmed finding.
func (s *Server) startReporterForAssessment(taskID, findingID, nodeID, evidenceVersion int64) {
	taskDesc, taskGoal := "", ""
	if taskID > 0 {
		if t, err := s.m.pg.GetTask(taskID); err == nil && t != nil {
			taskDesc, taskGoal = t.Description, t.Goal
		}
	}
	msg := fmt.Sprintf("A finding passed independent verification (assessment: confirmed, evidence_version=%d). Write its report. finding_id=%d, finding_node_id=%d, task_id=%d. ", evidenceVersion, findingID, nodeID, taskID) +
		"Read get_finding_traffic for that record and pass the version you read as evidence_version; then call update_finding_report(finding_id=finding_node_id, report, evidence_version)."
	s.StartTriggeredRun("reporter", fmt.Sprintf("Verified finding · task#%d", taskID), msg, taskID, false, taskDesc, taskGoal)
}

// startVerifierForFinding wakes the verifier for one finding, deduplicated on
// (finding_id, evidence_version).
func (s *Server) startVerifierForFinding(taskID, findingID, nodeID, evidenceVersion int64, reason string) bool {
	fresh, err := s.m.pg.EnqueueVerificationJob(taskID, findingID, evidenceVersion, reason)
	if err != nil || !fresh {
		return false
	}
	taskDesc, taskGoal := "", ""
	if taskID > 0 {
		if t, err := s.m.pg.GetTask(taskID); err == nil && t != nil {
			taskDesc, taskGoal = t.Description, t.Goal
		}
	}
	msg := fmt.Sprintf("%s\n\nfinding_id=%d, finding_node_id=%d, task_id=%d, evidence_version=%d", verifierToolCallMessage, findingID, nodeID, taskID, evidenceVersion)
	s.StartTriggeredRun(VerifierAgentKey, fmt.Sprintf("Verify finding · task#%d", taskID), msg, taskID, false, taskDesc, taskGoal)
	return true
}

// verifierActive reports whether the verifier trigger is enabled; the scheduler
// then routes report_finding events to the verifier first instead of the reporter.
func (s *Server) verifierActive() bool {
	if s.m.pg == nil {
		return false
	}
	triggers, err := s.m.pg.ListTriggersFor(VerifierAgentKey)
	if err != nil {
		return false
	}
	for _, t := range triggers {
		if t.Enabled && t.OnToolCall && containsFold(t.ToolNames, "report_finding") {
			return true
		}
	}
	return false
}

// seedVerifierAgent creates the verifier's tool binding and report_finding
// trigger once. The agent row and prompt come from the builtin seed.
func (s *Server) seedVerifierAgent() {
	if v, _, _ := s.m.pg.GetSetting(verifierSeedFlag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(verifierSeedFlag, "true") }()
	if a, err := s.m.pg.GetAgentByKey(VerifierAgentKey); err != nil || a == nil {
		log.Printf("[verifier] agent missing, seed skipped: %v", err)
		return
	}
	schema, _ := json.Marshal(s.toolSubmitVerificationAssessment().InputSchema())
	_ = s.m.pg.SeedTool(submitAssessmentTool, s.toolSubmitVerificationAssessment().Description(), schema, json.RawMessage(`["verifier"]`))
	if err := s.m.pg.AddAgentToToolBinding(VerifierAgentKey, []string{
		submitAssessmentTool, "get_task_node_detail", "list_task_findings", "get_finding_traffic",
		"get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces", "get_task_graph",
	}); err != nil {
		log.Printf("[verifier] failed to bind tools: %v", err)
	}
	_ = s.m.pg.SetAgentTriggerBehavior(VerifierAgentKey, "parallel", "none", 5)
	if _, err := s.m.pg.CreateTrigger(&db.AgentTrigger{
		AgentKey: VerifierAgentKey, Enabled: true, OnToolCall: true,
		ToolNames: []string{"report_finding"}, ToolCallMessage: verifierToolCallMessage,
	}); err != nil {
		log.Printf("[verifier] failed to create trigger: %v", err)
		return
	}
	log.Printf("[verifier] seeded the verifier agent binding + finding trigger")
}

// seedPlanDAGToolSchema backfills the Phase 5 add_intent properties on databases
// whose tools row was seeded before they existed (tools rows are first-insert
// only). Idempotent and cheap: one read, one write only when a property is
// missing. Runs on every startup, independently of the one-time verifier seed.
func (s *Server) seedPlanDAGToolSchema() {
	row, err := s.m.pg.GetTool("add_intent")
	if err != nil || row == nil || !row.System {
		return
	}
	var schema map[string]any
	if json.Unmarshal(row.Schema, &schema) != nil {
		return
	}
	props := objectProperty(schema, "properties")
	changed := false
	for name, prop := range addIntentSchemaProps() {
		if _, exists := props[name]; !exists {
			props[name] = prop
			changed = true
		}
	}
	if !changed {
		return
	}
	raw, err := json.Marshal(schema)
	if err != nil {
		return
	}
	if _, err := s.m.pg.Exec(`UPDATE tools SET schema=$1::jsonb, updated_at=now() WHERE key='add_intent' AND system`, string(raw)); err != nil {
		log.Printf("[plan-dag] add_intent schema backfill: %v", err)
		return
	}
	log.Printf("[plan-dag] add_intent schema gained the plan-DAG properties")
}

// postFindingVerification is called by the report_finding path: queue the
// verifier for the new finding when it is active.
func (s *Server) postFindingVerification(taskID, findingID, nodeID int64, evidenceVersion int64) {
	if !s.verifierActive() {
		return
	}
	s.startVerifierForFinding(taskID, findingID, nodeID, evidenceVersion, "finding registered")
}

// retryVerifier serves POST /api/findings/{id}/verifier: re-run the verifier on
// the finding's current evidence. Deduplicated while a run is pending.
func (s *Server) retryVerifier(w http.ResponseWriter, r *http.Request) {
	findingID, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	taskID := int64(0)
	if f.TaskID != nil {
		taskID = *f.TaskID
	}
	if !s.startVerifierForFinding(taskID, findingID, nodeIDOf(f), f.EvidenceVersion, "operator retry") {
		writeJSON(w, 200, map[string]any{"status": "already_queued"})
		return
	}
	writeJSON(w, 202, map[string]any{"status": "queued"})
}

// listAssessments serves GET /api/findings/{id}/assessments.
func (s *Server) listAssessments(w http.ResponseWriter, r *http.Request) {
	findingID, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	list, err := s.m.pg.ListFindingAssessments(findingID)
	if err != nil {
		writeErr(w, 500, "failed to load assessments")
		return
	}
	writeJSON(w, 200, map[string]any{"assessments": list})
}

func nodeIDOf(f *db.DBFinding) int64 {
	if f == nil || f.NodeID == nil {
		return 0
	}
	return *f.NodeID
}

// addIntentSchemaProps returns the Phase 5 add_intent schema properties.
func addIntentSchemaProps() map[string]any {
	props := map[string]any{
		"required_fact_ids":      map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Phase 5: fact node ids this intent requires. The intent is created blocked until each is confirmed, and is reopened automatically once they are."},
		"depends_on_intent_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Phase 5: intent node ids that must finish before this one; recorded as requires edges. Cycles and chains deeper than 16 are refused."},
		"expected_plan_revision": map[string]any{"type": "integer", "description": "Phase 5: the plan_revision you read from get_task_graph. The call is refused with plan_revision_conflict when the plan changed since."},
	}
	return props
}
