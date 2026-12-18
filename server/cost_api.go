package server

import (
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/llmpool"
)

// taskCost serves GET /api/tasks/{id}/cost: the priced spend of one task from
// the always-on llm_usage ledger (prices from the profile's per-million fields).
// incomplete=true means at least one model/profile pair has no price set.
func (s *Server) taskCost(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	if s.m.pg == nil {
		writeJSON(w, 200, map[string]any{"task_id": t.ID, "usd": 0.0, "incomplete": false, "by_model": []any{}})
		return
	}
	cost, err := s.m.pg.TaskCostUSD(t.ID)
	if err != nil {
		writeErr(w, 500, "cost lookup failed: "+err.Error())
		return
	}
	writeJSON(w, 200, cost)
}

// costOracle serves GET /api/llm/cost-oracle?profile=<id>: read-only probe of
// the gateway spend oracle (LiteLLM GET /key/info by default when
// ARTEX_COST_ORACLE_URL is unset). Unconfigured/failing gateway returns
// {configured:true, ok:false, error:...} without blocking.
func (s *Server) costOracle(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeJSON(w, 200, map[string]any{"configured": false})
		return
	}
	var p *llmProfileView
	profiles, err := s.m.pg.ListProfiles()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	pid := strings.TrimSpace(r.URL.Query().Get("profile"))
	for _, pr := range profiles {
		if pid == "" || i64s(pr.ID) == pid {
			full, err := s.m.pg.ProfileByID(pr.ID)
			if err == nil && full != nil {
				p = &llmProfileView{id: full.ID, base: full.BaseURL, key: full.APIKey, name: full.Name}
				break
			}
		}
	}
	if p == nil {
		writeJSON(w, 200, map[string]any{"configured": false})
		return
	}
	spendPath := envOr("ARTEX_COST_ORACLE_SPEND_PATH", "info.spend")
	limitPath := os.Getenv("ARTEX_COST_ORACLE_LIMIT_PATH")
	if limitPath == "" {
		limitPath = "info.max_budget"
	}
	target := strings.TrimSpace(os.Getenv("ARTEX_COST_ORACLE_URL"))
	if target == "" {
		if p.base == "" {
			writeJSON(w, 200, map[string]any{"configured": false, "reason": "profile has no base_url and ARTEX_COST_ORACLE_URL is unset"})
			return
		}
		target = strings.TrimRight(p.base, "/") + "/key/info?key=" + url.QueryEscape(p.key)
	} else {
		target = strings.ReplaceAll(target, "{key}", url.QueryEscape(p.key))
	}
	headers := map[string]string{"Authorization": "Bearer " + envOr("ARTEX_COST_ORACLE_AUTH_KEY", p.key)}
	res, err := llmpool.ReadSpending(r.Context(), &http.Client{Timeout: 8 * time.Second}, target, headers, spendPath, limitPath, "usd")
	if err != nil {
		writeJSON(w, 200, map[string]any{"configured": true, "ok": false, "error": err.Error()})
		return
	}
	out := map[string]any{"configured": true, "ok": true, "profile": p.name, "value": res.Value, "unit": res.Unit}
	if res.Limit != nil {
		out["limit"] = *res.Limit
		out["remaining"] = max(*res.Limit-res.Value, 0)
	}
	writeJSON(w, 200, out)
}

type llmProfileView struct {
	id   int64
	name string
	base string
	key  string
}

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}
