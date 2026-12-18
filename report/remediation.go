package report

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/knowledge"
)

// DefenseRecommendation mirrors Cerberos services/defense-brief.ts.
type DefenseRecommendation struct {
	Title            string `json:"title"`
	Rationale        string `json:"rationale"`
	Category         string `json:"category"`
	Effort           string `json:"effort"`
	PatchHint        string `json:"patch_hint,omitempty"`
	VerificationHint string `json:"verification_hint,omitempty"`
}

// DefenseBrief is the deterministic "offensive vaccine" for one finding: what
// to change to remove the root cause, no LLM required.
type DefenseBrief struct {
	FindingRef         int64                   `json:"finding_ref"`
	FindingTitle       string                  `json:"finding_title"`
	Severity           string                  `json:"severity"`
	VulnClass          string                  `json:"vuln_class,omitempty"`
	AttackVector       string                  `json:"attack_vector,omitempty"`
	AffectedAssets     []int64                 `json:"affected_assets,omitempty"`
	EvidenceSummary    string                  `json:"evidence_summary,omitempty"`
	RecommendedActions []DefenseRecommendation `json:"recommended_actions"`
	CreatedAt          string                  `json:"created_at"`
}

// RemediationFor returns deterministic defensive recommendations for a finding
// vulnclass (and optional CWEs).
func RemediationFor(vulnClass string, cwes ...string) []DefenseRecommendation {
	advice := knowledge.RemediationFor(vulnClass, cwes...)
	out := make([]DefenseRecommendation, 0, len(advice))
	for _, a := range advice {
		out = append(out, DefenseRecommendation{
			Title: a.Title, Rationale: a.Rationale, Category: a.ActionCategory,
			Effort: a.Effort, PatchHint: a.PatchHint, VerificationHint: a.VerificationHint,
		})
	}
	return out
}

// BuildDefenseBrief builds the defense brief of a standalone finding row.
func BuildDefenseBrief(f *db.DBFinding, now time.Time) DefenseBrief {
	brief := DefenseBrief{
		FindingRef:      f.ID,
		FindingTitle:    nz(f.Name, nz(f.VulnClass, "Uncategorized")),
		Severity:        f.Severity,
		VulnClass:       f.VulnClass,
		AttackVector:    nz(f.Summary, ""),
		AffectedAssets:  append([]int64(nil), f.AssetIDs...),
		EvidenceSummary: f.VerificationNote,
		CreatedAt:       now.UTC().Format(time.RFC3339),
	}
	if strings.TrimSpace(brief.EvidenceSummary) == "" {
		brief.EvidenceSummary = fmt.Sprintf("PoE level %d, verification %s, %d bound traffic snapshot(s)", f.PoELevel, nz(f.VerificationStatus, "unknown"), f.TrafficCount)
	}
	brief.RecommendedActions = RemediationFor(f.VulnClass)
	return brief
}

// renderRemediation renders the compact deterministic remediation block for one
// finding, or "" when nothing is available.
func renderRemediation(vulnClass string) string {
	recs := RemediationFor(vulnClass)
	if len(recs) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("#### Remediation\n\n")
	for _, r := range recs {
		fmt.Fprintf(&b, "- **%s** _(%s, effort: %s)_ — %s\n", r.Title, r.Category, r.Effort, r.Rationale)
		if strings.TrimSpace(r.PatchHint) != "" {
			fmt.Fprintf(&b, "  - Fix hint: %s\n", r.PatchHint)
		}
		if strings.TrimSpace(r.VerificationHint) != "" {
			fmt.Fprintf(&b, "  - Verify: %s\n", r.VerificationHint)
		}
	}
	b.WriteString("\n")
	return b.String()
}

// TaskDefenseBrief is the task-level defensive hand-off: every finding's brief
// grouped by vuln class, with deduplicated recommendations and a Markdown
// rendering suitable for a developer remediation ticket.
type TaskDefenseBrief struct {
	TaskID             string                  `json:"task_id"`
	GeneratedAt        string                  `json:"generated_at"`
	FindingCount       int                     `json:"finding_count"`
	ByVulnClass        map[string]int          `json:"by_vuln_class"`
	Findings           []DefenseBrief          `json:"findings"`
	RecommendedActions []DefenseRecommendation `json:"recommended_actions"`
	Markdown           string                  `json:"markdown"`
}

// BuildTaskDefenseBrief builds the grouped defense brief for a task's findings.
func BuildTaskDefenseBrief(taskID string, findings []*db.DBFinding, now time.Time) TaskDefenseBrief {
	out := TaskDefenseBrief{
		TaskID:             taskID,
		GeneratedAt:        now.UTC().Format(time.RFC3339),
		FindingCount:       len(findings),
		ByVulnClass:        map[string]int{},
		Findings:           make([]DefenseBrief, 0, len(findings)),
		RecommendedActions: []DefenseRecommendation{},
	}
	seen := map[string]bool{}
	for _, f := range findings {
		class := strings.TrimSpace(f.VulnClass)
		if class == "" {
			class = "uncategorized"
		}
		out.ByVulnClass[class]++
		brief := BuildDefenseBrief(f, now)
		out.Findings = append(out.Findings, brief)
		for _, rec := range brief.RecommendedActions {
			key := strings.ToLower(rec.Title + "\x00" + rec.Category)
			if seen[key] {
				continue
			}
			seen[key] = true
			out.RecommendedActions = append(out.RecommendedActions, rec)
		}
	}
	out.Markdown = renderTaskDefenseBriefMarkdown(out)
	return out
}

func renderTaskDefenseBriefMarkdown(b TaskDefenseBrief) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# Defense brief — task %s\n\n", b.TaskID)
	fmt.Fprintf(&sb, "- **Generated at**: %s\n- **Findings**: %d\n\n", b.GeneratedAt, b.FindingCount)
	if len(b.Findings) == 0 {
		sb.WriteString("No findings recorded for this task; nothing to remediate.\n")
		return sb.String()
	}
	sb.WriteString("## Findings by class\n\n")
	classes := make([]string, 0, len(b.ByVulnClass))
	for c := range b.ByVulnClass {
		classes = append(classes, c)
	}
	sort.Strings(classes)
	for _, c := range classes {
		fmt.Fprintf(&sb, "- **%s**: %d\n", c, b.ByVulnClass[c])
	}
	sb.WriteString("\n## Recommended actions (deduplicated)\n\n")
	for _, r := range b.RecommendedActions {
		fmt.Fprintf(&sb, "- **%s** _(%s, effort: %s)_ — %s\n", r.Title, r.Category, r.Effort, r.Rationale)
		if strings.TrimSpace(r.PatchHint) != "" {
			fmt.Fprintf(&sb, "  - Fix hint: %s\n", r.PatchHint)
		}
		if strings.TrimSpace(r.VerificationHint) != "" {
			fmt.Fprintf(&sb, "  - Verify: %s\n", r.VerificationHint)
		}
	}
	sb.WriteString("\n## Findings\n\n")
	for _, f := range b.Findings {
		fmt.Fprintf(&sb, "### #%d [%s] %s\n\n", f.FindingRef, strings.ToUpper(nz(f.Severity, "unrated")), f.FindingTitle)
		if strings.TrimSpace(f.VulnClass) != "" {
			fmt.Fprintf(&sb, "- **Vuln class**: %s\n", f.VulnClass)
		}
		if len(f.AffectedAssets) > 0 {
			fmt.Fprintf(&sb, "- **Affected assets**: %d\n", len(f.AffectedAssets))
		}
		if strings.TrimSpace(f.EvidenceSummary) != "" {
			fmt.Fprintf(&sb, "- **Evidence**: %s\n", f.EvidenceSummary)
		}
		for _, r := range f.RecommendedActions {
			fmt.Fprintf(&sb, "  - %s — %s\n", r.Title, r.Rationale)
		}
		sb.WriteString("\n")
	}
	return sb.String()
}
