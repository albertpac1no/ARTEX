package agent

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/Autumn-27/artex/knowledge"
	actool "github.com/Autumn-27/norma/tool"
)

// knowledgeLookup is a read-only taxonomy lookup shared by the planner and the
// workers. It has no task store dependency: the pack is embedded in the binary.
func (t *ToolSet) knowledgeLookup() actool.CoreTool {
	return readTool("knowledge_lookup",
		"Look up a stable security taxonomy or doctrine entry by id or keyword. Sources: attack (MITRE ATT&CK technique), wstg (OWASP Web Security Testing Guide test), cwe (MITRE Common Weakness Enumeration), kb (Cerberos doctrine knowledge base: RCE ladders, payload matrices, unauth-panel lists, lateral movement, OOB canary discipline), cve-playbooks (CVE playbook titles/hints; use cve_playbook_lookup for product/version matching). Use it to choose a test or technique while planning, or to cite an id when reporting a finding or fact. Returns id, name, category, tags, a capped description and the canonical url; truncated=true means the full text is at the url. Read-only.",
		obj(map[string]any{
			"source": str("source to search: attack, wstg, cwe, kb or cve-playbooks"),
			"query":  str("entry id (for example T1190, WSTG-ATHN-01, CWE-79) or keywords"),
			"limit":  intp("maximum matches, default 5, max 20"),
		}, "source", "query"),
		knowledgeLookupRun)
}

func knowledgeLookupRun(_ context.Context, in json.RawMessage) (actool.Result, error) {
	var a struct {
		Source string `json:"source"`
		Query  string `json:"query"`
		Limit  int    `json:"limit"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf("invalid input: " + err.Error()), nil
	}
	pack, err := knowledge.Default()
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	source := strings.ToLower(strings.TrimSpace(a.Source))
	matches, total, err := pack.Search(source, a.Query, a.Limit)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return jsonResult(map[string]any{
		"source":  source,
		"query":   strings.TrimSpace(a.Query),
		"matches": matches,
		"total":   total,
	})
}

// cvePlaybookLookup is a read-only deterministic lookup over the embedded CVE
// playbook registry (ported from Cerberos, Copyright (C) 2025 Keygraph, Inc.,
// AGPL-3.0). No network: matching is a pure function over the data.
func (t *ToolSet) cvePlaybookLookup() actool.CoreTool {
	return readTool("cve_playbook_lookup",
		"Deterministic CVE playbook lookup from the embedded registry (no network). Give product and version (e.g. product=\"php\", version=\"8.2.30\") to get playbooks whose version window covers that version, with fingerprint probes, non-destructive confirmation probes, exploit hints and references. Give cve (e.g. CVE-2021-44228) or query to search by CVE id, product or keyword. A version/fingerprint match is only a LEAD, never a finding: run a benign probe and report only with live evidence. Read-only.",
		obj(map[string]any{
			"product": str("observed software product, e.g. php, php-fpm, next.js, log4j, shiro, spring"),
			"version": str("observed version string, e.g. 8.2.30; paired with product"),
			"cve":     str("exact CVE id to look up, e.g. CVE-2021-44228"),
			"query":   str("keyword search over playbook id, title, CVE ids and hints"),
			"limit":   intp("maximum keyword matches, default 5, max 20"),
		}),
		cvePlaybookLookupRun)
}

func cvePlaybookLookupRun(_ context.Context, in json.RawMessage) (actool.Result, error) {
	var a struct {
		Product string `json:"product"`
		Version string `json:"version"`
		CVE     string `json:"cve"`
		Query   string `json:"query"`
		Limit   int    `json:"limit"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf("invalid input: " + err.Error()), nil
	}
	pack, err := knowledge.Default()
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	product, version := strings.TrimSpace(a.Product), strings.TrimSpace(a.Version)
	if product != "" || version != "" {
		if product == "" || version == "" {
			return actool.Errorf("product and version are required together"), nil
		}
		matches := pack.MatchPlaybooks(product, version)
		return jsonResult(map[string]any{
			"product": product,
			"version": version,
			"matches": matches,
			"total":   len(matches),
			"note":    "A version match is a lead, not a finding: run a benign probe before reporting.",
		})
	}
	query := strings.TrimSpace(a.CVE)
	if query == "" {
		query = strings.TrimSpace(a.Query)
	}
	if query == "" {
		return actool.Errorf("provide product+version, cve or query"), nil
	}
	matches, total := pack.SearchPlaybooks(query, a.Limit)
	out := make([]knowledge.CVEPlaybook, len(matches))
	copy(out, matches)
	return jsonResult(map[string]any{
		"query":   query,
		"matches": out,
		"total":   total,
	})
}
