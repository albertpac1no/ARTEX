package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func sarifNode(id int64, payload string) *db.Node {
	return &db.Node{ID: id, Kind: db.KindFinding, State: "confirmed", Payload: json.RawMessage(payload), CreatedAt: time.Unix(0, 0).UTC()}
}

func sarifInput() Input {
	return Input{
		Title: "sarif task", GeneratedAt: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
		Findings: []*db.Node{
			sarifNode(11, `{"vulnclass":"SQL Injection (CWE-89)","name":"sqli","severity":"high","summary":"login param id is injectable","evidence":{"poc":"curl 'http://t/?id=1 OR 1=1--'"},"url":"https://target.example/login?token=SECRET"}`),
			sarifNode(12, `{"vulnclass":"XSS","name":"xss","severity":"low","summary":"reflected","location":"/search?q=<script>"}`),
			sarifNode(13, `{"vulnclass":"XSS","name":"dup","severity":"low","summary":"duplicate","status":"duplicate"}`),
		},
		Quality: map[int64]db.FindingQuality{
			11: {FindingMeta: db.FindingMeta{ID: 501, Status: "confirmed", TrafficCount: 3}, VerificationStatus: db.VerificationVerified, PoeLevel: 3, EvidenceVersion: 2},
			12: {FindingMeta: db.FindingMeta{ID: 502}, VerificationStatus: db.VerificationUnverified, EvidenceVersion: 1},
		},
		Assessments: map[int64]*db.FindingAssessment{501: {Outcome: db.AssessmentConfirmed, CVSSVector: "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", CVSSScore: 7.5, SeverityRecommended: "high", Confidence: 90}},
	}
}

func decodeSARIF(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var log map[string]any
	if err := json.Unmarshal(b, &log); err != nil {
		t.Fatalf("SARIF is not JSON: %v", err)
	}
	return log
}

func TestSARIFStructureAndKinds(t *testing.T) {
	b, err := SARIF(sarifInput(), "test")
	if err != nil {
		t.Fatal(err)
	}
	log := decodeSARIF(t, b)
	if log["version"] != "2.1.0" || !strings.HasPrefix(log["$schema"].(string), "https://") {
		t.Fatalf("header: %v %v", log["version"], log["$schema"])
	}
	run := log["runs"].([]any)[0].(map[string]any)
	driver := run["tool"].(map[string]any)["driver"].(map[string]any)
	if driver["name"] != "ARTEX" || driver["version"] != "test" || driver["informationUri"] != SARIFInformationURI {
		t.Fatalf("driver: %v", driver)
	}
	results := run["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("results: %d (triaged duplicate must be excluded like in Markdown)", len(results))
	}
	byRule := map[string]map[string]any{}
	for _, r := range results {
		m := r.(map[string]any)
		byRule[m["ruleId"].(string)] = m
	}
	sqli := byRule["ARTEX/sql injection (cwe-89)/"]
	if sqli == nil {
		for id := range byRule {
			if strings.HasPrefix(id, "ARTEX/sql") {
				sqli = byRule[id]
			}
		}
	}
	if sqli == nil {
		t.Fatalf("sqli result missing: %v", byRule)
	}
	if sqli["kind"] != "fail" || sqli["level"] != "error" {
		t.Errorf("verified finding: kind=%v level=%v, want fail/error", sqli["kind"], sqli["level"])
	}
	props := sqli["properties"].(map[string]any)
	if props["finding_id"] != float64(501) || props["evidence_version"] != float64(2) || props["assessment_outcome"] != "confirmed" || props["cvss_vector"] != "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" {
		t.Errorf("properties: %v", props)
	}
	fp := sqli["partialFingerprints"].(map[string]any)["artexFinding/v1"].(string)
	if !strings.HasPrefix(fp, "AH") || len(fp) != 34 {
		t.Errorf("fingerprint %q", fp)
	}
	// Query string (token) must never leak into a location.
	loc := sqli["locations"].([]any)[0].(map[string]any)["physicalLocation"].(map[string]any)["artifactLocation"].(map[string]any)
	if uri := loc["uri"].(string); uri != "https://target.example/login" {
		t.Errorf("location uri %q", uri)
	}
	xss := byRule["ARTEX/xss"]
	if xss == nil {
		t.Fatalf("xss result missing: %v", byRule)
	}
	if xss["kind"] != "review" || xss["level"] != "note" { // low severity maps to note
		t.Errorf("unverified finding: kind=%v level=%v, want review/note", xss["kind"], xss["level"])
	}
	rules := driver["rules"].([]any)
	if len(rules) != 2 {
		t.Fatalf("rules: %d", len(rules))
	}
	// No PoC text anywhere in the export.
	if strings.Contains(string(b), "OR 1=1") || strings.Contains(string(b), "SECRET") || strings.Contains(string(b), "<script>") {
		t.Error("SARIF carries payload or secret text")
	}
	// ruleIndex points at a rule with the same id.
	for _, rr := range results {
		m := rr.(map[string]any)
		if rules[int(m["ruleIndex"].(float64))].(map[string]any)["id"] != m["ruleId"] {
			t.Errorf("ruleIndex %v does not match ruleId %v", m["ruleIndex"], m["ruleId"])
		}
	}
}

func TestSARIFFingerprintIsStable(t *testing.T) {
	a := parseFinding(sarifNode(1, `{"vulnclass":"XSS","name":"x","summary":"Reflected   input"}`))
	b := parseFinding(sarifNode(999, `{"vulnclass":"xss","name":"X","summary":"reflected input"}`))
	if SARIFFindingFingerprint(a) != SARIFFindingFingerprint(b) {
		t.Fatal("fingerprint depends on ids, case or whitespace")
	}
	c := parseFinding(sarifNode(1, `{"vulnclass":"XSS","name":"x","summary":"Stored input"}`))
	if SARIFFindingFingerprint(a) == SARIFFindingFingerprint(c) {
		t.Fatal("different findings share a fingerprint")
	}
}

func TestSARIFEmptyAndRefuted(t *testing.T) {
	b, err := SARIF(Input{Findings: nil}, "")
	if err != nil {
		t.Fatal(err)
	}
	run := decodeSARIF(t, b)["runs"].([]any)[0].(map[string]any)
	if results, ok := run["results"].([]any); !ok || len(results) != 0 {
		t.Fatalf("empty report results: %v", run["results"])
	}
	in := sarifInput()
	in.Findings = []*db.Node{sarifNode(11, `{"vulnclass":"XSS","name":"x","summary":"s"}`)}
	in.Quality = map[int64]db.FindingQuality{11: {FindingMeta: db.FindingMeta{ID: 9}, VerificationStatus: db.VerificationFalsePositive}}
	b, _ = SARIF(in, "v")
	res := decodeSARIF(t, b)["runs"].([]any)[0].(map[string]any)["results"].([]any)[0].(map[string]any)
	if res["kind"] != "review" || res["level"] != "note" {
		t.Fatalf("refuted finding: %v", res)
	}
	if uri := SafeLocationURI("javascript:alert(1)"); uri != "javascript:alert(1)" {
		t.Errorf("non-http location %q", uri)
	}
	if SafeLocationURI("") != "" {
		t.Error("empty location")
	}
}
