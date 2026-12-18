// Scout gating (Cerberos port, Phase 4).
//
// Copyright (C) 2025 Keygraph, Inc. — AGPL-3.0-or-later.
//
// Ported from cerberos/commander/scout-gating.ts plus ARTEX's explicit
// skip_recon_when_assets_known / scout_required_for gating over the local
// asset graph. Missing, malformed or stale scout verdicts degrade to "all
// domains apply" — the gate must never shrink coverage below the legacy
// behaviour.
package agent

import (
	"context"
	"encoding/json"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

type ScoutDifficulty string

const (
	ScoutEasy    ScoutDifficulty = "easy"
	ScoutMedium  ScoutDifficulty = "medium"
	ScoutHard    ScoutDifficulty = "hard"
	ScoutUnknown ScoutDifficulty = "unknown"
)

type ScoutDomainVerdict struct {
	Applies  bool   `json:"applies"`
	Evidence string `json:"evidence,omitempty"`
}

// ScoutDomainsReport is the shape of a scout_domains.json verdict.
type ScoutDomainsReport struct {
	Difficulty ScoutDifficulty               `json:"difficulty"`
	TechStack  []string                      `json:"tech_stack"`
	Domains    map[string]ScoutDomainVerdict `json:"domains"`
}

// ScoutExcluded records one domain the scout ruled out, with its evidence.
type ScoutExcluded struct {
	Domain   string `json:"domain"`
	Evidence string `json:"evidence"`
}

// ScoutGateResult is the pure gate output.
type ScoutGateResult struct {
	Applicable []string        `json:"applicable"`
	Excluded   []ScoutExcluded `json:"excluded"`
	Difficulty string          `json:"difficulty"`
	Degraded   bool            `json:"degraded"`
}

// DefaultScoutDomains is the Cerberos vulnerability-domain order used when the
// caller has no explicit list.
var DefaultScoutDomains = []string{"injection", "xss", "auth", "ssrf", "xxe", "deserialization", "race", "logic", "crypto"}

var scoutFenceRe = regexp.MustCompile("(?s)```(?:json)?\\s*\\n(.*?)```")

// ParseScoutReport extracts a ScoutDomainsReport from a bare or fenced JSON
// body. Returns nil when no candidate parses with a domains object.
func ParseScoutReport(raw string) *ScoutDomainsReport {
	candidates := []string{}
	for _, m := range scoutFenceRe.FindAllStringSubmatch(raw, -1) {
		if len(m) > 1 && strings.TrimSpace(m[1]) != "" {
			candidates = append(candidates, m[1])
		}
	}
	first := strings.Index(raw, "{")
	last := strings.LastIndex(raw, "}")
	if first != -1 && last > first {
		candidates = append(candidates, raw[first:last+1])
	}
	for _, c := range candidates {
		var parsed struct {
			Difficulty string                     `json:"difficulty"`
			TechStack  []any                      `json:"tech_stack"`
			Domains    map[string]json.RawMessage `json:"domains"`
		}
		if err := json.Unmarshal([]byte(c), &parsed); err != nil {
			continue
		}
		if parsed.Domains == nil {
			continue
		}
		rep := &ScoutDomainsReport{Difficulty: ScoutUnknown, TechStack: []string{}, Domains: map[string]ScoutDomainVerdict{}}
		switch parsed.Difficulty {
		case "easy":
			rep.Difficulty = ScoutEasy
		case "medium":
			rep.Difficulty = ScoutMedium
		case "hard":
			rep.Difficulty = ScoutHard
		}
		for _, t := range parsed.TechStack {
			if s, ok := t.(string); ok {
				rep.TechStack = append(rep.TechStack, s)
			}
		}
		for k, v := range parsed.Domains {
			var verdict ScoutDomainVerdict
			if json.Unmarshal(v, &verdict) == nil {
				rep.Domains[k] = verdict
			}
		}
		return rep
	}
	return nil
}

// GateDomains applies a parsed scout verdict to the domain list: domains with
// applies=false are excluded (with evidence), everything else applies (ordered
// easy-first as the scout returned them).
func GateDomains(report *ScoutDomainsReport, domains []string) ScoutGateResult {
	if len(domains) == 0 {
		domains = DefaultScoutDomains
	}
	out := ScoutGateResult{Applicable: []string{}, Excluded: []ScoutExcluded{}, Difficulty: string(ScoutUnknown)}
	if report == nil {
		out.Applicable = append(out.Applicable, domains...)
		out.Degraded = true
		return out
	}
	out.Difficulty = string(report.Difficulty)
	for _, d := range domains {
		if v, ok := report.Domains[d]; ok && !v.Applies {
			ev := v.Evidence
			if ev == "" {
				ev = "scout says no"
			}
			out.Excluded = append(out.Excluded, ScoutExcluded{Domain: d, Evidence: ev})
		} else {
			out.Applicable = append(out.Applicable, d)
		}
	}
	return out
}

// LoadScoutGate reads <repoPath>/.shannon/deliverables/scout_domains.json and
// gates the domains. Missing or malformed files yield the degraded all-domains
// result.
func LoadScoutGate(repoPath string, domains []string) ScoutGateResult {
	raw, err := os.ReadFile(repoPath + "/.shannon/deliverables/scout_domains.json")
	if err != nil {
		return GateDomains(nil, domains)
	}
	rep := ParseScoutReport(string(raw))
	if rep == nil {
		return GateDomains(nil, domains)
	}
	return GateDomains(rep, domains)
}

// ScoutGatingDecision is the recon-skip decision derived from constraints and
// the task's asset graph.
type ScoutGatingDecision struct {
	Skip        bool   `json:"skip_recon"`
	Reason      string `json:"reason"`
	MinHosts    int    `json:"min_hosts,omitempty"`
	MatchedRule string `json:"matched_rule,omitempty"`
}

var skipReconRe = regexp.MustCompile(`(?i)skip_recon_when_assets_known(?:\s*(?:=|>=|≥)\s*(\d+))?`)
var scoutRequiredRe = regexp.MustCompile(`(?i)scout_required_for(?:\s*(?:=|>=|≥)\s*(\d+))?`)

// ShouldSkipRecon decides whether the planner should skip recon intents for
// this task. Rules (first match wins):
//   - constraint "skip_recon_when_assets_known" (optional =N, default 3):
//     skip recon when the task's asset graph already holds >= N hosts.
//   - constraint "scout_required_for" (optional =N, default 3): require recon
//     until >= N hosts are known, then skip.
//   - heuristic env ARTEX_SCOUT_GATING=1: skip recon when >= 5 hosts are known.
func ShouldSkipRecon(knownHosts int, constraints []db.Constraint) ScoutGatingDecision {
	minHosts := 3
	for _, c := range constraints {
		if m := skipReconRe.FindStringSubmatch(c.Text); m != nil {
			n := minHosts
			if m[1] != "" {
				if v, err := strconv.Atoi(m[1]); err == nil && v > 0 {
					n = v
				}
			}
			if knownHosts >= n {
				return ScoutGatingDecision{Skip: true, MinHosts: n, MatchedRule: "skip_recon_when_assets_known",
					Reason: "asset graph already holds " + strconv.Itoa(knownHosts) + " hosts (>= " + strconv.Itoa(n) + "); skip recon and test known assets directly"}
			}
			return ScoutGatingDecision{Skip: false, MinHosts: n, MatchedRule: "skip_recon_when_assets_known"}
		}
		if m := scoutRequiredRe.FindStringSubmatch(c.Text); m != nil {
			n := minHosts
			if m[1] != "" {
				if v, err := strconv.Atoi(m[1]); err == nil && v > 0 {
					n = v
				}
			}
			if knownHosts >= n {
				return ScoutGatingDecision{Skip: true, MinHosts: n, MatchedRule: "scout_required_for",
					Reason: "scout is only required until " + strconv.Itoa(n) + " hosts are known; asset graph holds " + strconv.Itoa(knownHosts)}
			}
			return ScoutGatingDecision{Skip: false, MinHosts: n, MatchedRule: "scout_required_for"}
		}
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_SCOUT_GATING")); v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "on") {
		if knownHosts >= 5 {
			return ScoutGatingDecision{Skip: true, MinHosts: 5, MatchedRule: "heuristic",
				Reason: "asset graph already holds " + strconv.Itoa(knownHosts) + " hosts; heuristic skips recon"}
		}
	}
	return ScoutGatingDecision{}
}

// scoutGatingBlock returns a planner directive when gating says recon can be
// skipped; empty otherwise.
func (p *Planner) scoutGatingBlock(ctx context.Context, taskID int64, ts *db.ExplorationStore, as *db.AssetStore) string {
	if as == nil || taskID <= 0 {
		return ""
	}
	constraints, _ := ts.ListConstraints()
	hosts, err := as.HostsByTask(taskID)
	if err != nil {
		return ""
	}
	d := ShouldSkipRecon(len(hosts), constraints)
	if !d.Skip {
		return ""
	}
	return "\n\n[Scout gating (asset graph heuristic — " + d.MatchedRule + ")]: " + d.Reason +
		". Do not spend new intents on recon/asset discovery or re-enumerating known hosts; dispatch vulnerability-testing intents against the existing hosts (use the existing asset/scope tools only when a specific unknown path or host blocks a concrete test)."
}
