package agent

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestParseLadderThresholds(t *testing.T) {
	th, err := ParseLadderThresholds("10m:rebrief,20m:escalate,30m:park,max_rebriefs=3,max_escalations=2")
	if err != nil {
		t.Fatal(err)
	}
	if th.ReBriefMinutes != 10 || th.EscalateMinutes != 20 || th.ParkMinutes != 30 || th.MaxReBriefs != 3 || th.MaxEscalations != 2 {
		t.Fatalf("parsed = %+v", th)
	}
	if th, err := ParseLadderThresholds(""); err != nil || th != DefaultLadderThresholds {
		t.Fatalf("empty = %+v err=%v", th, err)
	}
	if th, err := ParseLadderThresholds("15m:re-brief, 30m:escalate, 45m:park"); err != nil || th.ReBriefMinutes != 15 || th.ParkMinutes != 45 {
		t.Fatalf("re-brief alias: %+v err=%v", th, err)
	}
	for _, bad := range []string{"15m", "0m:rebrief", "abc:rebrief", "15m:nope", "max_rebriefs=x", "-5m:rebrief"} {
		if _, err := ParseLadderThresholds(bad); err == nil {
			t.Errorf("bad spec %q accepted", bad)
		}
	}
}

func TestLadderEnvAndResolve(t *testing.T) {
	t.Setenv("ARTEX_ESCALATION_LADDER", "")
	if en, _ := LadderEnv(); en {
		t.Fatal("unset env must be off")
	}
	if en, _ := ResolveLadderConfig(false, ""); en {
		t.Fatal("ladder must be off by default")
	}
	t.Setenv("ARTEX_ESCALATION_LADDER", "off")
	if en, _ := LadderEnv(); en {
		t.Fatal("off env must be off")
	}
	t.Setenv("ARTEX_ESCALATION_LADDER", "5m:rebrief,10m:escalate,15m:park")
	en, th := LadderEnv()
	if !en || th.ReBriefMinutes != 5 || th.EscalateMinutes != 10 || th.ParkMinutes != 15 {
		t.Fatalf("env spec = %v %+v", en, th)
	}
	// Task thresholds override env thresholds; task disable does not override env-on.
	en, th = ResolveLadderConfig(false, "20m:rebrief,40m:escalate,60m:park")
	if !en || th.ReBriefMinutes != 20 || th.ParkMinutes != 60 {
		t.Fatalf("task override = %v %+v", en, th)
	}
	t.Setenv("ARTEX_ESCALATION_LADDER", "")
	if en, _ := ResolveLadderConfig(true, ""); !en {
		t.Fatal("task opt-in must enable")
	}
	if en, th := ResolveLadderConfig(false, "bogus"); en || th != DefaultLadderThresholds {
		t.Fatalf("bogus task spec should fall back: %v %+v", en, th)
	}
}

func TestNextLadderStep(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	at := func(min int) time.Time { return base.Add(time.Duration(min) * time.Minute) }
	iso := base.Format(time.RFC3339)
	th := DefaultLadderThresholds
	cases := []struct {
		name  string
		state LadderState
		now   time.Time
		want  LadderStep
	}{
		{"before first rung", LadderState{FirstDispatchedAt: iso}, at(14), LadderNone},
		{"at re-brief", LadderState{FirstDispatchedAt: iso}, at(15), LadderReBrief},
		{"second re-brief", LadderState{FirstDispatchedAt: iso, ReBriefs: 1}, at(20), LadderReBrief},
		{"re-briefs exhausted -> escalate", LadderState{FirstDispatchedAt: iso, ReBriefs: 2}, at(20), LadderEscalate},
		{"re-briefs+escalations exhausted -> park", LadderState{FirstDispatchedAt: iso, ReBriefs: 2, Escalations: 1}, at(20), LadderPark},
		{"at escalate", LadderState{FirstDispatchedAt: iso}, at(30), LadderEscalate},
		{"escalation exhausted -> park", LadderState{FirstDispatchedAt: iso, Escalations: 1}, at(35), LadderPark},
		{"at park", LadderState{FirstDispatchedAt: iso}, at(45), LadderPark},
		{"way past park", LadderState{FirstDispatchedAt: iso}, at(999), LadderPark},
		{"park outranks escalate", LadderState{FirstDispatchedAt: iso}, at(45), LadderPark},
		{"bad timestamp", LadderState{FirstDispatchedAt: "nope"}, at(60), LadderNone},
		{"future timestamp", LadderState{FirstDispatchedAt: base.Add(time.Hour).Format(time.RFC3339)}, at(0), LadderNone},
		{"empty timestamp", LadderState{}, at(60), LadderNone},
	}
	for _, c := range cases {
		if got := NextLadderStep(c.state, c.now, th); got != c.want {
			t.Errorf("%s: got %s want %s", c.name, got, c.want)
		}
	}
	// Custom thresholds (stricter caps).
	custom := LadderThresholds{ReBriefMinutes: 1, EscalateMinutes: 2, ParkMinutes: 3, MaxReBriefs: 0, MaxEscalations: 0}
	if got := NextLadderStep(LadderState{FirstDispatchedAt: iso}, at(1), custom); got != LadderPark {
		t.Errorf("exhausted caps at 1m must park: %s", got)
	}
	oneEsc := LadderThresholds{ReBriefMinutes: 1, EscalateMinutes: 2, ParkMinutes: 3, MaxReBriefs: 0, MaxEscalations: 1}
	if got := NextLadderStep(LadderState{FirstDispatchedAt: iso}, at(1), oneEsc); got != LadderEscalate {
		t.Errorf("maxReBriefs=0 must escalate: %s", got)
	}
	if got := NextLadderStep(LadderState{FirstDispatchedAt: iso}, at(1), oneEsc); got != LadderEscalate {
		t.Errorf("oneEsc: %s", got)
	}
	if got := NextLadderStep(LadderState{FirstDispatchedAt: iso}, at(0), custom); got != LadderNone {
		t.Errorf("custom before rung: %s", got)
	}
	if m := DefaultReBriefMission("drain vault"); !strings.Contains(m, "drain vault") || !strings.Contains(m, "different angle") {
		t.Errorf("rebrief mission = %q", m)
	}
	if m := DefaultEscalationMission("drain vault"); !strings.Contains(m, "drain vault") || !strings.Contains(m, "general") {
		t.Errorf("escalation mission = %q", m)
	}
}

func TestScoutGating(t *testing.T) {
	rep := ParseScoutReport("blah\n```json\n{\"difficulty\":\"easy\",\"tech_stack\":[\"next\",3],\"domains\":{\"xss\":{\"applies\":false,\"evidence\":\"no html sink\"},\"injection\":{\"applies\":true}}}\n```")
	if rep == nil || rep.Difficulty != ScoutEasy || len(rep.TechStack) != 1 || rep.TechStack[0] != "next" {
		t.Fatalf("parse = %+v", rep)
	}
	gate := GateDomains(rep, []string{"xss", "injection", "ssrf"})
	if len(gate.Applicable) != 2 || gate.Applicable[0] != "injection" || gate.Applicable[1] != "ssrf" || len(gate.Excluded) != 1 || gate.Excluded[0].Domain != "xss" || gate.Excluded[0].Evidence != "no html sink" {
		t.Fatalf("gate = %+v", gate)
	}
	if gate.Degraded || gate.Difficulty != "easy" {
		t.Fatalf("gate meta = %+v", gate)
	}
	// Malformed / missing verdict -> degraded, all domains apply.
	for _, raw := range []string{"not json", `{"difficulty":"weird"}`, `{"domains":{}}`, `{"domains":{"xss":{"applies":false}}}`} {
		r := ParseScoutReport(raw)
		g := GateDomains(r, nil)
		if r == nil {
			if !g.Degraded || len(g.Applicable) != len(DefaultScoutDomains) {
				t.Fatalf("degraded for %q: %+v", raw, g)
			}
		} else if g.Degraded {
			t.Fatalf("parsed report must not be degraded: %q %+v", raw, g)
		}
	}
	r := ParseScoutReport(`{"domains":{"xss":{"applies":false}}}`)
	if r == nil || r.Difficulty != ScoutUnknown || len(r.TechStack) != 0 {
		t.Fatalf("bare json parse = %+v", r)
	}
	g := GateDomains(r, []string{"xss", "injection"})
	if len(g.Excluded) != 1 || g.Excluded[0].Evidence != "scout says no" || g.Difficulty != "unknown" {
		t.Fatalf("default evidence = %+v", g)
	}
	dir := t.TempDir()
	if g := LoadScoutGate(dir, nil); !g.Degraded {
		t.Fatalf("missing file should degrade: %+v", g)
	}
}

func TestShouldSkipRecon(t *testing.T) {
	t.Setenv("ARTEX_SCOUT_GATING", "")
	c := func(text string) []db.Constraint { return []db.Constraint{{Text: text}} }
	if d := ShouldSkipRecon(10, nil); d.Skip {
		t.Fatalf("no rule must not skip: %+v", d)
	}
	if d := ShouldSkipRecon(2, c("skip_recon_when_assets_known")); d.Skip || d.MatchedRule != "skip_recon_when_assets_known" {
		t.Fatalf("below default threshold: %+v", d)
	}
	if d := ShouldSkipRecon(2, c("skip_recon_when_assets_known")); !ShouldSkipRecon(3, c("skip_recon_when_assets_known")).Skip {
		t.Fatalf("at default threshold: %+v", d)
	}
	if d := ShouldSkipRecon(4, c("skip_recon_when_assets_known=5")); d.Skip || d.MinHosts != 5 {
		t.Fatalf("custom threshold below: %+v", d)
	}
	if d := ShouldSkipRecon(5, c("please enforce skip_recon_when_assets_known = 5")); !d.Skip || d.MinHosts != 5 {
		t.Fatalf("custom threshold at: %+v", d)
	}
	if d := ShouldSkipRecon(10, c("skip_recon_when_assets_known=10 normal constraint")); !d.Skip {
		t.Fatalf("first matching rule must win: %+v", d)
	}
	if d := ShouldSkipRecon(2, c("scout_required_for")); d.Skip {
		t.Fatalf("scout required before 3 hosts: %+v", d)
	}
	if d := ShouldSkipRecon(3, c("scout_required_for")); !d.Skip || d.MatchedRule != "scout_required_for" {
		t.Fatalf("scout satisfied at 3 hosts: %+v", d)
	}
	t.Setenv("ARTEX_SCOUT_GATING", "1")
	if d := ShouldSkipRecon(4, nil); d.Skip {
		t.Fatalf("heuristic below 5: %+v", d)
	}
	if d := ShouldSkipRecon(5, nil); !d.Skip || d.MatchedRule != "heuristic" {
		t.Fatalf("heuristic at 5: %+v", d)
	}
	if d := ShouldSkipRecon(5, c("unrelated constraint")); !d.Skip {
		t.Fatalf("heuristic with unrelated constraint: %+v", d)
	}
}
