package knowledge

import (
	"embed"
	"encoding/json"
	"strings"
	"sync"
)

//go:embed data/remediation.json
var remediationFS embed.FS

// RemediationAdvice is one deterministic defensive recommendation for a CWE.
type RemediationAdvice struct {
	CWE              string `json:"cwe"`
	Category         string `json:"category"`
	Title            string `json:"title"`
	Rationale        string `json:"rationale"`
	ActionCategory   string `json:"action_category"`
	Effort           string `json:"effort"`
	PatchHint        string `json:"patch_hint,omitempty"`
	VerificationHint string `json:"verification_hint,omitempty"`
}

type remediationPack struct {
	Entries           []RemediationAdvice `json:"entries"`
	VulnclassFallback map[string][]string `json:"vulnclass_fallback"`
}

var (
	remediationOnce sync.Once
	remediationData remediationPack
	remediationErr  error
)

func loadRemediation() (remediationPack, error) {
	remediationOnce.Do(func() {
		raw, err := remediationFS.ReadFile("data/remediation.json")
		if err != nil {
			remediationErr = err
			return
		}
		remediationErr = json.Unmarshal(raw, &remediationData)
	})
	return remediationData, remediationErr
}

// CWEsForVulnClass resolves a finding's vulnclass (e.g. "sql-injection",
// "cwe-79", "stored-xss") to CWE ids using the curated fallback map.
func CWEsForVulnClass(vulnClass string) []string {
	pack, err := loadRemediation()
	if err != nil {
		return nil
	}
	key := strings.ToLower(strings.TrimSpace(vulnClass))
	if key == "" {
		return nil
	}
	if cwes, ok := pack.VulnclassFallback[key]; ok {
		return append([]string(nil), cwes...)
	}
	// "cwe-89: SQL Injection" or "CWE-89" prefix.
	if strings.HasPrefix(key, "cwe-") {
		id := key
		if i := strings.IndexAny(id, " :"); i > 0 {
			id = id[:i]
		}
		return []string{strings.ToUpper(id)}
	}
	// substring match against mapped vuln classes (e.g. "blind sql-injection")
	for k, cwes := range pack.VulnclassFallback {
		if len(k) >= 4 && strings.Contains(key, k) {
			return append([]string(nil), cwes...)
		}
	}
	return nil
}

// RemediationFor returns the deterministic defensive recommendations for a
// finding vulnclass (and optional CWE ids). Unknown classes get a generic
// process recommendation instead of a fabricated patch. Stable order.
func RemediationFor(vulnClass string, cwes ...string) []RemediationAdvice {
	pack, err := loadRemediation()
	if err != nil {
		return nil
	}
	all := append([]string{}, cwes...)
	all = append(all, CWEsForVulnClass(vulnClass)...)
	seen := map[string]bool{}
	out := []RemediationAdvice{}
	for _, cwe := range all {
		id := strings.ToUpper(strings.TrimSpace(cwe))
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		for _, e := range pack.Entries {
			if strings.EqualFold(e.CWE, id) {
				out = append(out, e)
				break
			}
		}
	}
	if len(out) == 0 {
		label := strings.TrimSpace(vulnClass)
		if label == "" {
			label = "unknown"
		}
		out = append(out, RemediationAdvice{
			CWE: "CWE-16", Category: label,
			Title:          "Validate and harden the affected functionality",
			Rationale:      "No specific deterministic playbook exists for this vulnerability class; apply the underlying guidance: validate input, enforce authorization server-side, and add a regression test for this exact payload.",
			ActionCategory: "process", Effort: "medium",
			VerificationHint: "Re-run the original proof-of-concept after the fix.",
		})
	}
	return out
}
