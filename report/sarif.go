package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// SARIF 2.1.0 export (OASIS Static Analysis Results Interchange Format).
// Same report-eligible filter as the Markdown report. A verified finding is a
// "fail" result; an unverified one is a "review" result, so a consumer never
// treats an unassessed claim as a confirmed defect. Evidence travels as metadata
// only (ids, versions, counts, hashes) — never response bodies, PoC text or
// credentials. Fingerprints are stable across runs and runs-independent of ids.

const sarifVersion = "2.1.0"
const sarifSchema = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

// SARIFInformationURI links the tool that produced the log.
const SARIFInformationURI = "https://github.com/Autumn-27/artex"

type sarifLog struct {
	Version  string     `json:"$schema"`
	Version2 string     `json:"version"`
	Runs     []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool               sarifTool           `json:"tool"`
	Invocations        []sarifInvocation   `json:"invocations,omitempty"`
	Results            []sarifResult       `json:"results"`
	ColumnKind         string              `json:"columnKind"`
	OriginalUriBaseIDs map[string]sarifURI `json:"originalUriBaseIds,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name                string          `json:"name"`
	Version             string          `json:"version"`
	InformationURI      string          `json:"informationUri"`
	Rules               []sarifRule     `json:"rules"`
	SupportedTaxonomies []sarifTaxonomy `json:"supportedTaxonomies,omitempty"`
}

type sarifTaxonomy struct {
	Name string `json:"name"`
}

type sarifRule struct {
	RuleID               string          `json:"id"`
	Name                 string          `json:"name,omitempty"`
	ShortDescription     sarifMessage    `json:"shortDescription"`
	FullDescription      *sarifMessage   `json:"fullDescription,omitempty"`
	HelpURI              string          `json:"helpUri,omitempty"`
	Help                 *sarifMessage   `json:"help,omitempty"`
	DefaultConfiguration sarifRuleConfig `json:"defaultConfiguration"`
	// Tags live in properties: reportingDescriptor has no top-level tags.
	Properties map[string]any `json:"properties,omitempty"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool   `json:"executionSuccessful"`
	StartTimeUTC        string `json:"startTimeUtc,omitempty"`
	EndTimeUTC          string `json:"endTimeUtc,omitempty"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Kind                string            `json:"kind"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties,omitempty"`
	Taxa                []sarifTaxon      `json:"taxa,omitempty"`
}

type sarifTaxon struct {
	ID string `json:"id"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

type sarifURI struct {
	URI string `json:"uri"`
}

// CWE reference for a rule, when the vuln class names one.
var cweRe = regexp.MustCompile(`(?i)\bCWE[-_ ]?(\d{1,5})\b`)

var unsafeURIRe = regexp.MustCompile(`[^A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+`)

// SafeLocationURI turns a target URL into a SARIF artifact URI. Absolute http(s)
// URLs keep scheme/host/path (query dropped: it can carry tokens); anything
// else is reduced to its safe characters. Empty when nothing safe remains.
func SafeLocationURI(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if u, err := url.Parse(raw); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
		return u.Scheme + "://" + u.Host + u.EscapedPath()
	}
	return unsafeURIRe.ReplaceAllString(raw, "")
}

// SARIFFindingFingerprint is the stable v1 partial fingerprint of a finding:
// a hash of the normalized class, name and summary. It does not depend on ids,
// task or time, so the same defect in two runs maps to the same fingerprint.
func SARIFFindingFingerprint(v findingView) string {
	norm := func(s string) string {
		r := []rune(strings.ToLower(strings.Join(strings.Fields(s), " ")))
		if len(r) > 256 {
			r = r[:256]
		}
		return string(r)
	}
	sum := sha256.Sum256([]byte(norm(v.VulnClass) + "\x1f" + norm(v.Name) + "\x1f" + norm(v.Summary)))
	return "AH" + hex.EncodeToString(sum[:])[:32]
}

// SARIF renders the report input as a SARIF 2.1.0 log.
func SARIF(in Input, toolVersion string) ([]byte, error) {
	run := sarifRun{ColumnKind: "unicodeCodePoints"}
	run.Tool.Driver = sarifDriver{
		Name: "ARTEX", Version: toolVersion, InformationURI: SARIFInformationURI,
		Rules:               []sarifRule{},
		SupportedTaxonomies: []sarifTaxonomy{{Name: "CWE"}},
	}
	if run.Tool.Driver.Version == "" {
		run.Tool.Driver.Version = "dev"
	}
	if !in.GeneratedAt.IsZero() {
		run.Invocations = []sarifInvocation{{ExecutionSuccessful: true, StartTimeUTC: in.GeneratedAt.UTC().Format(time.RFC3339), EndTimeUTC: time.Now().UTC().Format(time.RFC3339)}}
	}
	ruleIndex := map[string]int{}
	rule := func(v findingView) int {
		id := ruleIDFor(v.VulnClass)
		if i, ok := ruleIndex[id]; ok {
			return i
		}
		name := strings.TrimSpace(v.VulnClass)
		if name == "" {
			name = "unclassified"
		}
		r := sarifRule{
			RuleID: id, Name: name,
			ShortDescription:     sarifMessage{Text: name},
			DefaultConfiguration: sarifRuleConfig{Level: sarifLevel(v.Severity)},
		}
		r.Properties = map[string]any{"tags": []string{"security"}}
		if m := cweRe.FindStringSubmatch(v.VulnClass); m != nil {
			r.Properties["tags"] = []string{"security", "external/cwe/cwe-" + m[1]}
		}
		ruleIndex[id] = len(run.Tool.Driver.Rules)
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, r)
		return len(run.Tool.Driver.Rules) - 1
	}
	if len(in.Findings) == 0 {
		run.Results = []sarifResult{}
	}
	base := "%SRCROOT%"
	for _, n := range in.Findings {
		v := parseFinding(n)
		v.Q = qualityFromRows(n.ID, in.Quality)
		if row, ok := in.Quality[n.ID]; ok && strings.TrimSpace(row.Status) != "" {
			v.Status = row.Status
		}
		if db.FindingStatusInvalidatesGoal(v.Status) {
			continue // same eligibility rule as the Markdown report
		}
		idx := rule(v)
		res := sarifResult{
			RuleID: run.Tool.Driver.Rules[idx].RuleID, RuleIndex: idx,
			Kind:                "review",
			Level:               run.Tool.Driver.Rules[idx].DefaultConfiguration.Level,
			Message:             sarifMessage{Text: firstNonEmpty(v.Name, v.VulnClass, "finding")},
			PartialFingerprints: map[string]string{"artexFinding/v1": SARIFFindingFingerprint(v)},
			Properties: map[string]any{
				"finding_node_id": v.NodeID,
				"verification":    v.Q.Verification,
				"poe_level":       v.Q.PoE,
				"report_eligible": true,
			},
		}
		if v.Q.RecordID > 0 {
			res.Properties["finding_id"] = v.Q.RecordID
		}
		if v.Q.EvidenceVersion > 0 {
			res.Properties["evidence_version"] = v.Q.EvidenceVersion
		}
		if v.Q.TrafficCount > 0 {
			res.Properties["traffic_bindings"] = v.Q.TrafficCount
		}
		if v.Q.Verification == db.VerificationVerified {
			res.Kind = "fail"
		} else if v.Q.Verification == db.VerificationFalsePositive {
			// A refuted row that is still report-eligible is surfaced for review.
			res.Kind = "review"
			res.Level = "note"
		}
		if v.Summary != "" {
			res.Properties["summary"] = truncateRunes(v.Summary, 500)
		}
		if m := cweRe.FindStringSubmatch(v.VulnClass); m != nil {
			res.Taxa = []sarifTaxon{{ID: m[1]}}
		}
		if a := in.Assessments[v.Q.RecordID]; a != nil {
			res.Properties["assessment_outcome"] = a.Outcome
			res.Properties["assessment_confidence"] = a.Confidence
			if a.CVSSVector != "" {
				res.Properties["cvss_vector"] = a.CVSSVector
				res.Properties["cvss_score"] = a.CVSSScore
			}
			if a.Outcome == db.AssessmentConfirmed && res.Kind == "fail" {
				if a.SeverityRecommended != "" {
					res.Level = sarifLevel(a.SeverityRecommended)
				}
			}
		}
		if uri := SafeLocationURI(findingLocation(n)); uri != "" {
			res.Locations = []sarifLocation{{PhysicalLocation: sarifPhysicalLocation{
				ArtifactLocation: sarifArtifactLocation{URI: uri, URIBaseID: base},
			}}}
			run.OriginalUriBaseIDs = map[string]sarifURI{"%SRCROOT%": {URI: "file:///"}}
		}
		run.Results = append(run.Results, res)
	}
	sort.SliceStable(run.Tool.Driver.Rules, func(i, j int) bool { return run.Tool.Driver.Rules[i].RuleID < run.Tool.Driver.Rules[j].RuleID })
	// Re-index after sorting.
	for i := range run.Results {
		for j, r := range run.Tool.Driver.Rules {
			if r.RuleID == run.Results[i].RuleID {
				run.Results[i].RuleIndex = j
				break
			}
		}
	}
	log := sarifLog{Version: sarifSchema, Version2: sarifVersion, Runs: []sarifRun{run}}
	return json.MarshalIndent(log, "", "  ")
}

func ruleIDFor(vulnClass string) string {
	v := strings.TrimSpace(strings.ToLower(vulnClass))
	if v == "" {
		return "ARTEX/unclassified"
	}
	return "ARTEX/" + strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		default:
			return '/'
		}
	}, v)
}

func sarifLevel(severity string) string {
	switch severityRank(severity) {
	case 0:
		return "error"
	case 1:
		return "error"
	case 2:
		return "warning"
	default:
		return "note"
	}
}

func findingLocation(n *db.Node) string {
	var p struct {
		Location string `json:"location"`
		URL      string `json:"url"`
		Asset    string `json:"asset"`
		Target   struct {
			URL string `json:"url"`
		} `json:"target"`
		Evidence struct {
			URL string `json:"url"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return firstNonEmpty(p.Location, p.URL, p.Target.URL, p.Asset)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
