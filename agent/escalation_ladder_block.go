package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// ladderNow is a test seam for the deterministic escalation ladder clock.
var ladderNow = time.Now

// escalationLadderBlock evaluates the deterministic escalation ladder for the
// task's open goals and returns a directive block for the planner prompt. It
// is a no-op (returns "") unless the ladder is enabled for the task (opt-in)
// or ARTEX_ESCALATION_LADDER is set. When a rung fires the tracker is
// advanced (re-brief/escalate) or the goal is parked (abandoned with reason +
// activity log). The LLM planner cannot override a ladder decision: the
// directive sits in the round's situational block.
func (p *Planner) escalationLadderBlock(ctx context.Context, ts *db.ExplorationStore, emit func(db.Activity)) string {
	if p == nil || ts == nil {
		return ""
	}
	settings, err := ts.GetLadderSettings()
	if err != nil {
		return ""
	}
	enabled, th := ResolveLadderConfig(settings.Enabled, settings.Thresholds)
	if !enabled {
		return ""
	}
	goals, err := ts.PlanningGoalsContext(ctx, 200)
	if err != nil {
		return ""
	}
	now := ladderNow()
	var b strings.Builder
	for _, g := range goals {
		if g == nil || g.Kind != db.KindGoal || g.State != "open" {
			continue
		}
		text := goalNodeText(g)
		tracked, err := ts.TouchLadderGoal(g.ID, now)
		if err != nil {
			continue
		}
		step := NextLadderStep(LadderState{FirstDispatchedAt: tracked.FirstDispatchedAt, ReBriefs: tracked.ReBriefs, Escalations: tracked.Escalations}, now, th)
		if step == LadderNone {
			continue
		}
		label := fmt.Sprintf("%q", text)
		if text == "" {
			label = fmt.Sprintf("goal #%d", g.ID)
		}
		switch step {
		case LadderReBrief:
			fmt.Fprintf(&b, "- ESCALATION LADDER — RE-BRIEF (rung %d/%d) for %s: %s Prefer re-briefing or steering a stuck intent to a new angle over re-running the same probe. Do NOT park or re-dispatch as already solved.\n",
				tracked.ReBriefs+1, th.MaxReBriefs, label, DefaultReBriefMission(text))
			if err := ts.RecordLadderStep(g.ID, "re-brief", "", now); err != nil {
				continue
			}
		case LadderEscalate:
			profileHint := ""
			if len(settings.EscalationProfileIDs) > 0 {
				ids := make([]string, 0, len(settings.EscalationProfileIDs))
				for _, id := range settings.EscalationProfileIDs {
					ids = append(ids, strconv.Itoa(id))
				}
				profileHint = " Use the task-configured escalation profile(s) [" + strings.Join(ids, ", ") + "] for the next intent on this goal."
			}
			fmt.Fprintf(&b, "- ESCALATION LADDER — ESCALATE (escalation %d/%d) for %s: %s%s Dispatch the stronger-profile intent now; a plain same-tier retry will not clear this rung.\n",
				tracked.Escalations+1, th.MaxEscalations, label, DefaultEscalationMission(text), profileHint)
			if err := ts.RecordLadderStep(g.ID, "escalate", "", now); err != nil {
				continue
			}
		case LadderPark:
			stalled := int(minutesSinceLadder(tracked.FirstDispatchedAt, now))
			reason := fmt.Sprintf("escalation ladder stop-loss: %s stalled for %dm (re-briefs=%d, escalations=%d)", label, stalled, tracked.ReBriefs, tracked.Escalations)
			if err := ts.RecordLadderStep(g.ID, "park", reason, now); err != nil {
				continue
			}
			if _, werr := ts.WaiveGoal(g.ID, reason, "escalation-ladder"); werr == nil {
				if emit != nil {
					emit(db.Activity{Worker: "planner", Kind: "result", Summary: "Escalation ladder parked " + label, Detail: reason, NodeID: &g.ID})
				}
			}
			fmt.Fprintf(&b, "- ESCALATION LADDER — PARKED %s: the goal hit the stop-loss and has been abandoned with reason %q. Stop dispatching new intents for it; do not re-open or re-brief it this task.\n", label, reason)
		}
	}
	if b.Len() == 0 {
		return ""
	}
	return "\n\n[Escalation ladder decisions (deterministic guardrails — these override contrary LLM suggestions for the named goals; thresholds re-brief=" +
		fmt.Sprintf("%dm, escalate=%dm, park=%dm", th.ReBriefMinutes, th.EscalateMinutes, th.ParkMinutes) + ")]:\n" + b.String()
}

func goalNodeText(n *db.Node) string {
	if n == nil {
		return ""
	}
	if len(n.Payload) > 0 {
		var payload struct {
			Text string `json:"text"`
		}
		if err := json.Unmarshal(n.Payload, &payload); err == nil && strings.TrimSpace(payload.Text) != "" {
			return strings.TrimSpace(payload.Text)
		}
	}
	return ""
}
