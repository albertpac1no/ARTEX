package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/skill"
	actool "github.com/Autumn-27/norma/tool"
	"gopkg.in/yaml.v3"
)

// SkillGateMeta is the optional `metadata.artex` frontmatter block of a skill.
// Skills without the block keep the pre-Phase-5 behaviour (visibility only);
// curated Decepticon imports and operator-created skills can restrict a skill to
// one or more agent roles and declare provenance.
type SkillGateMeta struct {
	// Agents is the agent allowlist (agent key or role). Empty = unrestricted.
	Agents []string `json:"agents,omitempty"`
	Role   string   `json:"role,omitempty"`
	// Roles is a descriptive category (e.g. exploitation), not the gate.
	Roles   []string `json:"roles,omitempty"`
	Phase   string   `json:"phase,omitempty"`
	Phases  []string `json:"phases,omitempty"`
	Tags    []string `json:"tags,omitempty"`
	Risk    string   `json:"risk,omitempty"`
	Source  string   `json:"source,omitempty"`
	License string   `json:"license,omitempty"`
}

// HasRoleGate reports whether the metadata restricts the skill to roles.
func (m SkillGateMeta) HasRoleGate() bool { return len(m.allowedRoles()) > 0 }

func (m SkillGateMeta) allowedRoles() []string {
	var out []string
	add := func(v string) {
		v = strings.ToLower(strings.TrimSpace(v))
		if v == "" || v == "all" || v == "*" {
			return
		}
		out = append(out, v)
	}
	add(m.Role)
	for _, r := range m.Agents {
		add(r)
	}
	for _, r := range m.Roles {
		if r == "verification" || r == "reporting" {
			add(r) // role categories that name a runtime agent family
		}
	}
	return out
}

// Allows reports whether an agent with role/key may load the skill. An empty
// allowlist means every agent is allowed. `mainagent` and `main` are aliases.
func (m SkillGateMeta) Allows(agentRole, agentKey string) bool {
	roles := m.allowedRoles()
	if len(roles) == 0 {
		return true
	}
	role := strings.ToLower(strings.TrimSpace(agentRole))
	key := strings.ToLower(strings.TrimSpace(agentKey))
	if role == "mainagent" {
		role = "main"
	}
	if key == "mainagent" {
		key = "main"
	}
	for _, r := range roles {
		if r == role || r == key {
			return true
		}
	}
	return false
}

// SkillDeniedReason returns the gating denial reason for an agent, or "".
func (m SkillGateMeta) DenyReason(agentRole, agentKey string) string {
	if m.Allows(agentRole, agentKey) {
		return ""
	}
	return "role_not_allowed"
}

// parseSkillGateMeta reads only the YAML frontmatter of SKILL.md and extracts
// metadata.artex (and falls back to a top-level `artex` block).
func parseSkillGateMeta(path string) (SkillGateMeta, bool) {
	const maxRead = 256 << 10
	f, err := os.Open(path)
	if err != nil {
		return SkillGateMeta{}, false
	}
	defer f.Close()
	buf := make([]byte, maxRead)
	n, _ := f.Read(buf)
	raw := string(buf[:n])
	if !strings.HasPrefix(raw, "---") {
		return SkillGateMeta{}, false
	}
	rest := raw[3:]
	if i := strings.IndexByte(rest, '\n'); i >= 0 {
		rest = rest[i+1:]
	} else {
		return SkillGateMeta{}, false
	}
	end := strings.Index(rest, "\n---")
	if end < 0 {
		// Accept a closing delimiter at EOF too.
		trimmed := strings.TrimSpace(rest)
		if !strings.HasSuffix(trimmed, "---") {
			return SkillGateMeta{}, false
		}
		end = strings.LastIndex(rest, "---")
	}
	var doc struct {
		Metadata struct {
			Artex map[string]any `yaml:"artex"`
		} `yaml:"metadata"`
		Artex   map[string]any `yaml:"artex"`
		License string         `yaml:"license"`
	}
	if err := yaml.Unmarshal([]byte(rest[:end]), &doc); err != nil {
		return SkillGateMeta{}, false
	}
	block := doc.Metadata.Artex
	if len(block) == 0 {
		block = doc.Artex
	}
	if len(block) == 0 {
		return SkillGateMeta{}, false
	}
	m := SkillGateMeta{
		Role:    stringFromAny(block["role"]),
		Phase:   stringFromAny(block["phase"]),
		Risk:    stringFromAny(block["risk"]),
		Source:  stringFromAny(block["source"]),
		License: firstNonEmpty(stringFromAny(block["license"]), strings.TrimSpace(doc.License)),
		Agents:  stringListFromAny(block["agents"]),
		Phases:  stringListFromAny(block["phases"]),
		Tags:    stringListFromAny(block["tags"]),
	}
	m.Roles = stringListFromAny(block["roles"])
	m.Phase = firstNonEmpty(m.Phase, strings.Join(m.Phases, ","))
	if len(m.Agents) == 0 {
		m.Agents = stringListFromAny(block["allowed_roles"])
	}
	return m, true
}

func stringFromAny(v any) string {
	switch s := v.(type) {
	case string:
		return strings.TrimSpace(s)
	case []any:
		return strings.Join(stringListFromAny(s), ",")
	}
	return ""
}

func stringListFromAny(v any) []string {
	var out []string
	switch s := v.(type) {
	case string:
		for _, part := range strings.Split(s, ",") {
			if p := strings.TrimSpace(part); p != "" {
				out = append(out, p)
			}
		}
	case []any:
		for _, item := range s {
			if str, ok := item.(string); ok && strings.TrimSpace(str) != "" {
				out = append(out, strings.TrimSpace(str))
			}
		}
	case []string:
		for _, item := range s {
			if strings.TrimSpace(item) != "" {
				out = append(out, strings.TrimSpace(item))
			}
		}
	}
	return out
}

// loadSkillGateMetaMap parses role/provenance metadata for every loadable skill
// directory under skillDir. Errors are per-skill and only mean "no metadata".
func loadSkillGateMetaMap(skillDir string, reg *skill.Registry) map[string]SkillGateMeta {
	out := map[string]SkillGateMeta{}
	if reg == nil {
		return out
	}
	for _, s := range reg.List() {
		if s.Dir == "" {
			continue
		}
		dirName := filepath.Base(s.Dir)
		if m, ok := parseSkillGateMeta(filepath.Join(s.Dir, "SKILL.md")); ok {
			out[dirName] = m
		}
	}
	return out
}

// skillSearchResult is the summary-only representation returned by the
// search_skills tool and GET /api/skills/search. It never includes instructions.
type skillSearchResult struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	License     string   `json:"license,omitempty"`
	Agents      []string `json:"agents,omitempty"`
	Role        string   `json:"role,omitempty"`
	Roles       []string `json:"roles,omitempty"`
	Phase       string   `json:"phase,omitempty"`
	Risk        string   `json:"risk,omitempty"`
	Source      string   `json:"source,omitempty"`
}

func skillSearchResults(reg *skill.Registry, meta map[string]SkillGateMeta, query string, role, key string, limit int) []skillSearchResult {
	if reg == nil {
		return []skillSearchResult{}
	}
	q := strings.ToLower(strings.TrimSpace(query))
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	terms := strings.Fields(q)
	out := []skillSearchResult{}
	for _, s := range reg.List() {
		name := s.Name
		if s.Dir != "" {
			name = filepath.Base(s.Dir)
		}
		m := meta[name]
		if role != "" || key != "" {
			if m.DenyReason(role, key) != "" {
				continue
			}
		}
		hay := strings.ToLower(name + " " + s.Description + " " + m.Phase + " " + m.Risk + " " + m.Role + " " + strings.Join(m.Roles, " ") + " " + strings.Join(m.Tags, " "))
		ok := true
		for _, t := range terms {
			if !strings.Contains(hay, t) {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		out = append(out, skillSearchResult{
			Name:        name,
			Description: s.Description,
			License:     firstNonEmpty(m.License, s.License),
			Role:        m.Role,
			Roles:       m.Roles,
			Phase:       m.Phase,
			Risk:        m.Risk,
			Source:      m.Source,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// buildSkillSearchTool builds the search_skills tool using the norma tool API.
func buildSkillSearchTool(reg *skill.Registry, meta map[string]SkillGateMeta, role, key string) actool.CoreTool {
	return wrTool("search_skills",
		"Search available skills by keyword and return summary metadata only (name, description, role/phase/risk). Use it when the Skill index is long; then invoke the chosen skill with Skill.",
		objSchema(map[string]any{
			"query": strParam("keywords to match against skill name and description"),
			"limit": map[string]any{"type": "integer", "description": "maximum number of results (default 20, max 100)"},
		}, "query"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Query string `json:"query"`
				Limit int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			res := skillSearchResults(reg, meta, a.Query, role, key, a.Limit)
			return jsonResult(map[string]any{"results": res, "count": len(res)})
		})
}

// skillSummariesForAPI powers GET /api/skills/search (metadata only).
func (s *Server) skillSummariesForAPI(query, role, agentKey string, limit int) []skillSearchResult {
	allReg, _ := loadSkillsConfined(s.skillDir)
	if allReg == nil {
		return []skillSearchResult{}
	}
	meta := loadSkillGateMetaMap(s.skillDir, allReg)
	return skillSearchResults(allReg, meta, query, role, agentKey, limit)
}

// ensure unused fmt/agent imports stay intentional
var _ = fmt.Sprintf
var _ = agent.RunInfo{}
