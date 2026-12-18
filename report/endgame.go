package report

import (
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Endgame reconciliation (ported from Cerberos report/endgame.ts, "captured ≠
// submitted"): every finding whose standalone row is machine-verified must be
// rendered in the report. A verified row that is missing from the Findings
// section (no linked exploration node, deleted node, beyond the 1000-finding
// report cap, or excluded by a triage race) is surfaced as a gap so the caller
// never silently drops a confirmed finding.

// ReconciliationGap describes one verified finding missing from the report.
type ReconciliationGap struct {
	Reason           string `json:"reason"`
	FindingID        int64  `json:"finding_id"`
	NodeID           *int64 `json:"node_id,omitempty"`
	Name             string `json:"name"`
	Severity         string `json:"severity"`
	Status           string `json:"status,omitempty"`
	VulnClass        string `json:"vuln_class,omitempty"`
	VerificationNote string `json:"verification_note,omitempty"`
}

// Reconciliation is the endgame diff for one report render.
type Reconciliation struct {
	VerifiedCount int                 `json:"verified_count"`
	ReportedCount int                 `json:"reported_count"`
	Gaps          []ReconciliationGap `json:"gaps"`
}

// Reconcile compares the verified standalone findings of a task against the
// finding nodes the report renders. It is pure: it uses the same exclusion rule
// as Markdown (a finding triaged false_positive/duplicate/ignored is left out
// unless its standalone status is overridden).
func Reconcile(in Input) Reconciliation {
	res := Reconciliation{VerifiedCount: len(in.Verified), Gaps: []ReconciliationGap{}}
	if len(in.Verified) == 0 {
		return res
	}
	// Rendered node set: same rules as Markdown's findings loop.
	rendered := make(map[int64]bool, len(in.Findings))
	for _, n := range in.Findings {
		status := ""
		if v := parseFinding(n); v.Status != "" {
			status = v.Status
		}
		if row, ok := in.Quality[n.ID]; ok && strings.TrimSpace(row.Status) != "" {
			status = row.Status
		}
		if db.FindingStatusInvalidatesGoal(status) {
			continue
		}
		rendered[n.ID] = true
	}
	for _, v := range in.Verified {
		if v.NodeID != nil && rendered[*v.NodeID] {
			res.ReportedCount++
			continue
		}
		g := ReconciliationGap{
			FindingID:        v.FindingID,
			NodeID:           v.NodeID,
			Name:             v.Name,
			Severity:         v.Severity,
			Status:           v.Status,
			VulnClass:        v.VulnClass,
			VerificationNote: v.VerificationNote,
		}
		status := v.Status
		if v.NodeID != nil {
			if row, ok := in.Quality[*v.NodeID]; ok && strings.TrimSpace(row.Status) != "" {
				status = row.Status
			}
		}
		g.Status = status
		switch {
		case v.NodeID == nil:
			g.Reason = "no exploration node linked (node_id is null)"
		case db.FindingStatusInvalidatesGoal(status):
			g.Reason = fmt.Sprintf("triage status %q excludes the finding from the report despite verified evidence", status)
		default:
			g.Reason = "verified finding not rendered (missing from findings list, node deleted, or beyond the report cap)"
		}
		res.Gaps = append(res.Gaps, g)
	}
	return res
}

// renderReconciliation returns the appended reconciliation section, or "" when
// there are no gaps.
func renderReconciliation(r Reconciliation) string {
	if len(r.Gaps) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("## Reconciliation — verified findings missing from this report\n\n")
	fmt.Fprintf(&b, "Verified standalone findings: %d; rendered in the Findings section: %d; gaps: %d. The following findings are verified but were not rendered above, so they are listed here instead of being silently dropped:\n\n",
		r.VerifiedCount, r.ReportedCount, len(r.Gaps))
	for _, g := range r.Gaps {
		name := nz(g.Name, nz(g.VulnClass, "Uncategorized"))
		fmt.Fprintf(&b, "- **%s** (finding #%d", name, g.FindingID)
		if g.NodeID != nil {
			fmt.Fprintf(&b, ", node #%d", *g.NodeID)
		}
		if g.Severity != "" {
			fmt.Fprintf(&b, ", severity %s", g.Severity)
		}
		fmt.Fprintf(&b, ") — %s\n", g.Reason)
		if strings.TrimSpace(g.VerificationNote) != "" {
			fmt.Fprintf(&b, "  - verification note: %s\n", strings.TrimSpace(g.VerificationNote))
		}
	}
	b.WriteString("\n")
	return b.String()
}
