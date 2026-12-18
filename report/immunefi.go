// Copyright (C) 2025 Keygraph, Inc. — AGPL-3.0-or-later.
//
// Immunefi v2.3 submission formatter, ported from Cerberos
// apps/worker/src/chimera/report/immunefi-formatter.ts.
//
// Emits one Markdown submission per critical/high/medium finding:
//
//	reward = min(0.10 * funds_at_risk_usd * multiplier, per_finding_cap_usd)
//
// with multipliers critical=1, high=0.5, medium=0.1. Low/info yield 0 and are
// not emitted. The estimate is an operator aid only; it never implies payout.
package report

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/db"
)

type ImmunefiOptions struct {
	WorkspaceDir     string
	Protocol         string
	Findings         []*db.Node
	FundsAtRiskUSD   float64
	PerFindingCapUSD float64
}

type ImmunefiFile struct {
	FindingID        int64
	Title            string
	Path             string
	EstimatedReward  float64
	ImmunefiSeverity string
}

func immunefiSeverity(sev string) (label string, multiplier float64, emit bool) {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case db.SeverityCritical:
		return "Critical", 1, true
	case db.SeverityHigh:
		return "High", 0.5, true
	case db.SeverityMedium:
		return "Medium", 0.1, true
	default:
		return "Low", 0, false
	}
}

// EstimateImmunefiReward returns the capped USD estimate for a severity.
func EstimateImmunefiReward(severity string, fundsAtRiskUSD, perFindingCapUSD float64) float64 {
	_, mult, emit := immunefiSeverity(severity)
	if !emit || fundsAtRiskUSD <= 0 {
		return 0
	}
	capUSD := perFindingCapUSD
	if capUSD <= 0 {
		capUSD = 50_000
	}
	return math.Floor(math.Min(0.10*fundsAtRiskUSD*mult, capUSD))
}

func formatUSD(v float64) string {
	// Simple en-US grouping without relying on locale data.
	n := int64(math.Round(v))
	neg := n < 0
	if neg {
		n = -n
	}
	s := fmt.Sprintf("%d", n)
	var parts []string
	for len(s) > 3 {
		parts = append([]string{s[len(s)-3:]}, parts...)
		s = s[:len(s)-3]
	}
	parts = append([]string{s}, parts...)
	out := "$" + strings.Join(parts, ",")
	if neg {
		out = "-" + out
	}
	return out
}

// FormatImmunefiSubmission renders one submission for a finding. ok=false when
// the finding's severity is not critical/high/medium.
func FormatImmunefiSubmission(protocol string, findings []*db.Node, f *db.Node, fundsAtRiskUSD, perFindingCapUSD float64) (string, string, float64, bool) {
	fv := parseFinding(f)
	label, mult, emit := immunefiSeverity(fv.Severity)
	if !emit {
		return "", "", 0, false
	}
	title := nz(fv.Name, nz(fv.VulnClass, "Unnamed finding"))
	capUSD := perFindingCapUSD
	if capUSD <= 0 {
		capUSD = 50_000
	}
	reward := EstimateImmunefiReward(fv.Severity, fundsAtRiskUSD, capUSD)
	var b strings.Builder
	fmt.Fprintf(&b, "# %s: %s\n\n", nz(protocol, "Protocol"), title)
	fmt.Fprintf(&b, "**Severity**: %s\n", label)
	fmt.Fprintf(&b, "**Estimated reward**: %s (= 0.10 × %s × %s, capped at %s)\n",
		formatUSD(reward), formatUSD(fundsAtRiskUSD), trimFloat(mult), formatUSD(capUSD))
	fmt.Fprintf(&b, "**Source**: ARTEX task finding (node #%d)\n", f.ID)
	fmt.Fprintf(&b, "**Domain**: %s\n\n", nz(fv.VulnClass, "unclassified"))
	b.WriteString("## Description\n\n")
	b.WriteString(nz(fv.Summary, "(narrative pending)"))
	b.WriteString("\n\n## Proof of concept\n\n")
	if nz(fv.PoC, "") != "" {
		b.WriteString(nz(fv.PoC, ""))
		b.WriteString("\n\n")
	}
	fmt.Fprintf(&b, "See the finding's `replay.sh` (`/api/findings/{id}/replay.sh`) and bound traffic artifacts for a deterministic reproduction.\n\n")
	b.WriteString("## Suggested fix\n\n")
	recs := RemediationFor(fv.VulnClass)
	if len(recs) == 0 {
		b.WriteString("Apply input validation, least-privilege access control, and add a regression test that fails before and passes after the fix.\n")
	}
	for _, r := range recs {
		fmt.Fprintf(&b, "- **%s** — %s", r.Title, r.Rationale)
		if r.PatchHint != "" {
			fmt.Fprintf(&b, " Patch: %s", r.PatchHint)
		}
		b.WriteString("\n")
	}
	return b.String(), label, reward, true
}

func trimFloat(v float64) string {
	if v == math.Trunc(v) {
		return fmt.Sprintf("%d", int64(v))
	}
	return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.2f", v), "0"), ".")
}

// ImmunefiMarkdown renders all eligible findings into a single document.
func ImmunefiMarkdown(protocol string, findings []*db.Node, fundsAtRiskUSD, perFindingCapUSD float64) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Immunefi submissions — %s\n\n", nz(protocol, "Protocol"))
	fmt.Fprintf(&b, "Funds at risk: %s. Estimated rewards use 0.10 × funds-at-risk × severity multiplier, capped at %s per finding. Estimates are indicative only.\n",
		formatUSD(fundsAtRiskUSD), formatUSD(func() float64 {
			if perFindingCapUSD <= 0 {
				return 50_000
			}
			return perFindingCapUSD
		}()))
	n := 0
	for _, f := range findings {
		md, _, _, ok := FormatImmunefiSubmission(protocol, findings, f, fundsAtRiskUSD, perFindingCapUSD)
		if !ok {
			continue
		}
		n++
		b.WriteString("\n---\n\n")
		b.WriteString(md)
	}
	if n == 0 {
		b.WriteString("\n_No critical/high/medium findings to submit._\n")
	}
	return b.String()
}

// EmitImmunefiSubmissions writes one Markdown file per eligible finding under
// <WorkspaceDir>/deliverables/bounty_submissions/<node-id>.md.
func EmitImmunefiSubmissions(opts ImmunefiOptions) ([]ImmunefiFile, error) {
	bountyDir := filepath.Join(opts.WorkspaceDir, "deliverables", "bounty_submissions")
	if err := os.MkdirAll(bountyDir, 0o700); err != nil {
		return nil, err
	}
	written := []ImmunefiFile{}
	for _, f := range opts.Findings {
		md, label, reward, ok := FormatImmunefiSubmission(opts.Protocol, opts.Findings, f, opts.FundsAtRiskUSD, opts.PerFindingCapUSD)
		if !ok {
			continue
		}
		p := filepath.Join(bountyDir, fmt.Sprintf("%d.md", f.ID))
		if err := os.WriteFile(p, []byte(md), 0o600); err != nil {
			return nil, err
		}
		written = append(written, ImmunefiFile{FindingID: f.ID, Title: parseFinding(f).Name, Path: p, EstimatedReward: reward, ImmunefiSeverity: label})
	}
	return written, nil
}
