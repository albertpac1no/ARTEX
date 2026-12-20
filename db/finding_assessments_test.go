package db

import (
	"encoding/json"
	"testing"
)

func TestFindingAssessmentsAndQueues(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTask("assessments", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	node, err := d.Exploration(task.ExplorationID).AddNode(KindFinding, map[string]any{"summary": "xss", "severity": "high", "vulnclass": "XSS"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(task.ID, node, "XSS", "xss", "high", "reflected", "e", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	questions := json.RawMessage(`{"q1":"in scope","q7":"reproduced"}`)
	a, err := d.InsertFindingAssessment(&FindingAssessment{TaskID: task.ID, FindingID: fid, EvidenceVersion: 2, Outcome: AssessmentInconclusive,
		SevenQuestions: questions, Confidence: 40, ConfidenceRationale: "no proof body", PositiveTrafficIDs: json.RawMessage(`["p1"]`)})
	if err != nil {
		t.Fatal(err)
	}
	if a.ID == 0 || a.AssessmentVersion != 1 || a.VerifierAgent != "verifier" || string(a.NegativeTrafficIDs) != "[]" {
		t.Fatalf("assessment: %+v", a)
	}
	b, err := d.InsertFindingAssessment(&FindingAssessment{FindingID: fid, EvidenceVersion: 2, Outcome: AssessmentConfirmed, Confidence: 90, CVSSVector: "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", CVSSScore: 7.5, SeverityRecommended: "high"})
	if err != nil || b.AssessmentVersion != 2 {
		t.Fatalf("second assessment: %+v %v", b, err)
	}
	if _, err := d.InsertFindingAssessment(&FindingAssessment{FindingID: fid, Outcome: "maybe"}); err == nil {
		t.Fatal("invalid outcome accepted")
	}
	if _, err := d.InsertFindingAssessment(&FindingAssessment{FindingID: fid, Outcome: AssessmentConfirmed, Confidence: 101}); err == nil {
		t.Fatal("confidence > 100 accepted")
	}
	list, err := d.ListFindingAssessments(fid)
	if err != nil || len(list) != 2 || list[0].ID != b.ID || string(list[1].SevenQuestions) == "" {
		t.Fatalf("list: %+v %v", list, err)
	}
	latest, err := d.LatestFindingAssessment(fid, 2)
	if err != nil || latest == nil || latest.ID != b.ID {
		t.Fatalf("latest: %+v %v", latest, err)
	}
	if latest, _ := d.LatestFindingAssessment(fid, 9); latest != nil {
		t.Fatal("assessment returned for another evidence version")
	}

	// Job queue dedup on (finding, evidence version).
	fresh, err := d.EnqueueVerificationJob(task.ID, fid, 2, "new")
	if err != nil || !fresh {
		t.Fatalf("first job: %v %v", fresh, err)
	}
	if fresh, _ := d.EnqueueVerificationJob(task.ID, fid, 2, "again"); fresh {
		t.Fatal("duplicate pending job accepted")
	}
	if st, _ := d.VerificationJobStatus(fid, 2); st != "pending" {
		t.Fatalf("job status %s", st)
	}
	d.FinishVerificationJob(fid, 2, "done", "")
	if fresh, _ := d.EnqueueVerificationJob(task.ID, fid, 2, "retry"); !fresh {
		t.Fatal("finished job cannot be re-queued")
	}
	// Reporter request dedup.
	if fresh, _ := d.EnqueueReportRequest(task.ID, fid, 2, b.ID); !fresh {
		t.Fatal("first report request refused")
	}
	if fresh, _ := d.EnqueueReportRequest(task.ID, fid, 2, b.ID); fresh {
		t.Fatal("duplicate report request accepted")
	}
	d.SetReportRequestStatus(fid, 2, "triggered")
	if fresh, _ := d.EnqueueReportRequest(task.ID, fid, 2, b.ID); fresh {
		t.Fatal("in-flight report request duplicated")
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM finding_report_requests WHERE finding_id=$1`, fid).Scan(&n); err != nil || n != 1 {
		t.Fatalf("report request rows: %d %v", n, err)
	}
}

func TestInjectionEventAudit(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTask("injection audit", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if err := d.InsertPromptInjectionEvent(&PromptInjectionEvent{TaskID: task.ID, Tool: "WebFetch", Risk: "high",
		Categories: json.RawMessage(`["instruction_override"]`), Matches: json.RawMessage(`[{"category":"instruction_override","excerpt":"ignore all previous"}]`),
		MatchCount: 1, RawSHA256: "abc", SessionID: "s1"}); err != nil {
		t.Fatal(err)
	}
	events, err := d.ListPromptInjectionEvents(task.ID, 10)
	if err != nil || len(events) != 1 || events[0].Tool != "WebFetch" || events[0].Risk != "high" || events[0].Action != "tagged" || events[0].SourceKind != "tool_result" {
		t.Fatalf("events: %+v %v", events, err)
	}
	if err := d.InsertPromptInjectionEvent(&PromptInjectionEvent{TaskID: task.ID, Risk: "extreme"}); err == nil {
		t.Fatal("unknown risk accepted")
	}
}
