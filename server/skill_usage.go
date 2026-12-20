package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/norma/skill"
	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// maxLedgerSkillName caps the skill name stored for a MISS — that string comes
// straight from the model and is otherwise unbounded.
const maxLedgerSkillName = 128

// meteredSkill wraps the Skill meta-tool to append one skill_usage row per call.
// The metering lives here rather than in Registry.OnInvoke because OnInvoke only
// receives the resolved Skill: it never fires for an unknown skill name (norma
// returns a tool error before the hook) and it cannot see the caller's args. Both
// matter — a miss tells you which procedure the agents wished existed.
type meteredSkill struct {
	actool.CoreTool
	pg       *db.DB
	reg      *skill.Registry
	agentKey string
	ri       agent.RunInfo
	// deny reports a skill that exists on disk but was filtered out of this
	// agent's registry (visibility or role gate), with the audit reason.
	deny func(name string) (found bool, reason string)
}

// meterSkillTool returns t unchanged when there is no DB to meter into.
func meterSkillTool(t actool.CoreTool, pg *db.DB, reg *skill.Registry, agentKey string, ri agent.RunInfo) actool.CoreTool {
	return meterSkillToolWithGate(t, pg, reg, agentKey, ri, nil)
}

func meterSkillToolWithGate(t actool.CoreTool, pg *db.DB, reg *skill.Registry, agentKey string, ri agent.RunInfo, deny func(string) (bool, string)) actool.CoreTool {
	if pg == nil {
		return t
	}
	return &meteredSkill{CoreTool: t, pg: pg, reg: reg, agentKey: agentKey, ri: ri, deny: deny}
}

func (m *meteredSkill) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if denied, name, reason, ok := m.denied(input); ok {
		return actool.Errorf(fmt.Sprintf("skill %q is not available to this agent (%s)", name, reason)), nil
	} else if !denied {
		m.record(input)
	}
	return m.CoreTool.Call(ctx, input, tc)
}

// denied audits (and reports) a call to a skill that exists on disk but is not
// in this agent's registry due to role gating or visibility.
func (m *meteredSkill) denied(input json.RawMessage) (bool, string, string, bool) {
	if m.deny == nil {
		return false, "", "", false
	}
	var in struct {
		Name string `json:"name"`
		Args string `json:"args"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return false, "", "", false
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || (m.reg != nil && func() bool { _, ok := m.reg.Get(name); return ok }()) {
		return false, name, "", false
	}
	found, reason := m.deny(name)
	if !found {
		return false, name, "", false
	}
	_ = m.recordDecision(name, len(in.Args), true, false, reason)
	return true, name, reason, true
}

func (m *meteredSkill) recordDecision(name string, argsLen int, found, allowed bool, deniedReason string) error {
	stored := name
	if !found {
		stored = cutLedgerSkillName(name) // only model-invented names are capped
	}
	err := m.pg.InsertSkillUsage(&db.SkillUsage{
		Skill:         stored,
		AgentKey:      m.agentKey,
		TaskID:        m.ri.TaskID,
		ExplorationID: m.ri.ExplorationID,
		IntentID:      m.ri.IntentID,
		SessionID:     m.ri.SessionID,
		ArgsLen:       argsLen,
		Found:         found,
		Allowed:       allowed,
		DeniedReason:  deniedReason,
	})
	if err != nil {
		log.Printf("[skillusage] insert: %v", err)
	}
	return err
}

// record appends the ledger row. Best-effort by design: a metering failure must
// never turn into a failed skill invocation, so every error path just logs.
func (m *meteredSkill) record(input json.RawMessage) {
	var in struct {
		Name string `json:"name"`
		Args string `json:"args"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return // malformed call; norma will reject it too
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return
	}
	// Resolve to the directory name so the ledger keys match agent_skill_visibility
	// and the skills page (a skill's display Name can differ from its directory).
	found := false
	if m.reg != nil {
		if s, ok := m.reg.Get(name); ok {
			found = true
			if s.Dir != "" {
				name = filepath.Base(s.Dir)
			}
		}
	}
	if !found {
		name = cutLedgerSkillName(name)
	}
	deniedReason := ""
	if found {
		if m.deny != nil {
			if dfound, reason := m.deny(name); dfound && reason != "" {
				deniedReason = reason
			}
		}
	}
	_ = m.recordDecision(name, len(in.Args), found, deniedReason == "", deniedReason)
}

func cutLedgerSkillName(name string) string {
	if len(name) <= maxLedgerSkillName {
		return name
	}
	cut := maxLedgerSkillName
	for cut > 0 && !utf8.RuneStart(name[cut]) {
		cut--
	}
	return name[:cut]
}
