// Deterministic escalation ladder (Cerberos port, Phase 4).
//
// Copyright (C) 2025 Keygraph, Inc. — AGPL-3.0-or-later.
//
// Ported from cerberos/commander/escalation-ladder.ts ("Sapper doctrine §4.6").
// Pure state machine, no LLM: a stalled goal climbs
//
//	stuck >= reBriefMinutes  -> re-brief: same tier, new angle (max 2)
//	stuck >= escalateMinutes -> escalate: higher-tier profile          (max 1)
//	stuck >= parkMinutes     -> park: stop-loss with a reason
//
// The ladder is off by default. It is enabled per task through the task's
// ladder settings (`PUT /api/tasks/{id}/ladder {"enabled":true}`) or globally
// by setting ARTEX_ESCALATION_LADDER to a threshold spec such as
// "15m:rebrief,30m:escalate,45m:park" (the string "off" forces it off).
package agent

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// LadderThresholds mirrors Cerberos LadderThresholds.
type LadderThresholds struct {
	ReBriefMinutes  int `json:"re_brief_minutes"`
	EscalateMinutes int `json:"escalate_minutes"`
	ParkMinutes     int `json:"park_minutes"`
	MaxReBriefs     int `json:"max_re_briefs"`
	MaxEscalations  int `json:"max_escalations"`
}

// DefaultLadderThresholds is Cerberos DEFAULT_LADDER_THRESHOLDS.
var DefaultLadderThresholds = LadderThresholds{
	ReBriefMinutes: 15, EscalateMinutes: 30, ParkMinutes: 45,
	MaxReBriefs: 2, MaxEscalations: 1,
}

// LadderStep is one rung decision.
type LadderStep string

const (
	LadderNone     LadderStep = "none"
	LadderReBrief  LadderStep = "re-brief"
	LadderEscalate LadderStep = "escalate"
	LadderPark     LadderStep = "park"
)

// LadderState is the per-goal tracker used by NextLadderStep.
type LadderState struct {
	FirstDispatchedAt string `json:"first_dispatched_at"`
	ReBriefs          int    `json:"re_briefs"`
	Escalations       int    `json:"escalations"`
}

// NextLadderStep decides the next rung for a stalled goal. The highest
// applicable rung wins; caps are respected (an exhausted goal parks).
// Unparseable timestamps yield elapsed=0 ("none").
func NextLadderStep(state LadderState, now time.Time, th LadderThresholds) LadderStep {
	elapsed := minutesSinceLadder(state.FirstDispatchedAt, now)
	if elapsed >= float64(th.ParkMinutes) {
		return LadderPark
	}
	if elapsed >= float64(th.EscalateMinutes) {
		if state.Escalations >= th.MaxEscalations {
			return LadderPark
		}
		return LadderEscalate
	}
	if elapsed >= float64(th.ReBriefMinutes) {
		if state.ReBriefs >= th.MaxReBriefs {
			if state.Escalations >= th.MaxEscalations {
				return LadderPark
			}
			return LadderEscalate
		}
		return LadderReBrief
	}
	return LadderNone
}

func minutesSinceLadder(iso string, now time.Time) float64 {
	then, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(iso))
	if err != nil {
		then, err = time.Parse(time.RFC3339, strings.TrimSpace(iso))
		if err != nil {
			return 0
		}
	}
	d := now.Sub(then).Minutes()
	if d < 0 {
		return 0
	}
	return d
}

// ParseLadderThresholds parses the compact threshold spec
// "15m:rebrief,30m:escalate,45m:park" (order-independent, optional
// "max_rebriefs=2"/"max_escalations=1" items). Empty input returns the
// defaults and nil.
func ParseLadderThresholds(spec string) (LadderThresholds, error) {
	th := DefaultLadderThresholds
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return th, nil
	}
	for _, item := range strings.Split(spec, ",") {
		item = strings.ToLower(strings.TrimSpace(item))
		if item == "" {
			continue
		}
		if k, v, ok := strings.Cut(item, "="); ok {
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil || n < 0 {
				return th, fmt.Errorf("invalid ladder threshold value %q", item)
			}
			switch strings.TrimSpace(k) {
			case "max_rebriefs", "maxre_briefs", "max-rebriefs":
				th.MaxReBriefs = n
			case "max_escalations", "max-escalations":
				th.MaxEscalations = n
			default:
				return th, fmt.Errorf("unknown ladder threshold key %q", k)
			}
			continue
		}
		durS, step, ok := strings.Cut(item, ":")
		if !ok {
			return th, fmt.Errorf("invalid ladder threshold item %q (want <minutes>m:<step>)", item)
		}
		durS = strings.TrimSuffix(strings.TrimSpace(durS), "m")
		mins, err := strconv.Atoi(strings.TrimSpace(durS))
		if err != nil || mins <= 0 {
			return th, fmt.Errorf("invalid ladder duration in %q", item)
		}
		switch strings.TrimSpace(step) {
		case "rebrief", "re-brief", "re_brief":
			th.ReBriefMinutes = mins
		case "escalate":
			th.EscalateMinutes = mins
		case "park":
			th.ParkMinutes = mins
		default:
			return th, fmt.Errorf("unknown ladder step %q in %q", step, item)
		}
	}
	return th, nil
}

// LadderEnv returns the operator-level ladder configuration from
// ARTEX_ESCALATION_LADDER. enabled=true when the variable holds a threshold
// spec (or "on"/"default"); "off" or unset means off.
func LadderEnv() (enabled bool, th LadderThresholds) {
	th = DefaultLadderThresholds
	raw := strings.TrimSpace(os.Getenv("ARTEX_ESCALATION_LADDER"))
	if raw == "" || strings.EqualFold(raw, "off") || raw == "0" || strings.EqualFold(raw, "false") {
		return false, th
	}
	if strings.EqualFold(raw, "on") || strings.EqualFold(raw, "default") {
		return true, th
	}
	parsed, err := ParseLadderThresholds(raw)
	if err != nil {
		return false, th
	}
	return true, parsed
}

// ResolveLadderConfig combines the task settings with the environment:
// enabled when the task opted in or the env spec turns it on; thresholds from
// the task spec, else the env spec, else the defaults.
func ResolveLadderConfig(taskEnabled bool, taskThresholds string) (enabled bool, th LadderThresholds) {
	envEnabled, envTh := LadderEnv()
	th = envTh
	if strings.TrimSpace(taskThresholds) != "" {
		if parsed, err := ParseLadderThresholds(taskThresholds); err == nil {
			th = parsed
		}
	}
	return taskEnabled || envEnabled, th
}

// DefaultReBriefMission is Cerberos defaultReBriefMission.
func DefaultReBriefMission(goal string) string {
	return fmt.Sprintf("Goal %q stalled. Re-approach from a different angle: enumerate entry points you have not probed yet, then verify the highest-impact one.", goal)
}

// DefaultEscalationMission is Cerberos defaultEscalationMission.
func DefaultEscalationMission(goal string) string {
	return fmt.Sprintf("Goal %q exhausted standard approaches. As the general: reason about the attack surface holistically, chain what is known, and confirm the single highest-value finding.", goal)
}
