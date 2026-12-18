package db

// TaskModelCost is the priced spend of one model/profile pair for a task.
type TaskModelCost struct {
	Model            string  `json:"model"`
	ProfileName      string  `json:"profile_name"`
	Calls            int64   `json:"calls"`
	InputTokens      int64   `json:"input_tokens"`
	FreshInputTokens int64   `json:"fresh_input_tokens"`
	OutputTokens     int64   `json:"output_tokens"`
	CacheReadTokens  int64   `json:"cache_read_tokens"`
	CacheWriteTokens int64   `json:"cache_write_tokens"`
	USD              float64 `json:"usd"`
	Priced           bool    `json:"priced"`
}

// TaskCost is the spend summary of one task, priced from llm_usage with the
// profile's configured per-million prices (the same price columns the dashboard
// uses; the unit is whatever the operator entered, normally USD/EUR).
// Incomplete is true when at least one model/profile pair has no price set, so
// the total is a lower bound and never claimed to be exact.
type TaskCost struct {
	TaskID     string          `json:"task_id"`
	USD        float64         `json:"usd"`
	Incomplete bool            `json:"incomplete"`
	ByModel    []TaskModelCost `json:"by_model"`
}

// TaskCostUSD returns the priced spend of one task from the always-on llm_usage
// ledger. A model/profile pair without any configured price (or with an empty
// profile name) contributes 0 and marks the result Incomplete.
func (d *DB) TaskCostUSD(taskID string) (TaskCost, error) {
	out := TaskCost{TaskID: taskID, ByModel: []TaskModelCost{}}
	if d == nil || taskID == "" {
		return out, nil
	}
	rows, err := d.Query(`
SELECT COALESCE(model,''), COALESCE(profile_name,''), COUNT(*),
       COALESCE(SUM(input_tokens::bigint),0), `+freshInputSumSQL+`,
       COALESCE(SUM(output_tokens::bigint),0),
       COALESCE(SUM(cache_read::bigint),0), COALESCE(SUM(cache_write::bigint),0)
FROM llm_usage
WHERE task_id=$1
GROUP BY model, profile_name
ORDER BY SUM(input_tokens) + SUM(output_tokens) DESC, model, profile_name`, taskID)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var m TaskModelCost
		if err := rows.Scan(&m.Model, &m.ProfileName, &m.Calls, &m.InputTokens, &m.FreshInputTokens,
			&m.OutputTokens, &m.CacheReadTokens, &m.CacheWriteTokens); err != nil {
			return out, err
		}
		out.ByModel = append(out.ByModel, m)
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	if len(out.ByModel) == 0 {
		return out, nil
	}
	type prices struct{ in, outp, cr, cw float64 }
	byName := map[string]prices{}
	prows, err := d.Query(`SELECT name, COALESCE(price_input_per_m,0), COALESCE(price_output_per_m,0), COALESCE(price_cache_read_per_m,0), COALESCE(price_cache_write_per_m,0) FROM llm_profiles`)
	if err != nil {
		return out, err
	}
	defer prows.Close()
	for prows.Next() {
		var n string
		var pr prices
		if err := prows.Scan(&n, &pr.in, &pr.outp, &pr.cr, &pr.cw); err != nil {
			return out, err
		}
		if _, seen := byName[n]; !seen {
			byName[n] = pr
		}
	}
	if err := prows.Err(); err != nil {
		return out, err
	}
	for i := range out.ByModel {
		m := &out.ByModel[i]
		pr, ok := byName[m.ProfileName]
		if !ok || (pr.in == 0 && pr.outp == 0 && pr.cr == 0 && pr.cw == 0) {
			out.Incomplete = true
			continue
		}
		m.Priced = true
		m.USD = float64(m.FreshInputTokens)/1e6*pr.in + float64(m.OutputTokens)/1e6*pr.outp +
			float64(m.CacheReadTokens)/1e6*pr.cr + float64(m.CacheWriteTokens)/1e6*pr.cw
		out.USD += m.USD
	}
	return out, nil
}
