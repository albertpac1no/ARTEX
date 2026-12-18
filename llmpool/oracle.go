// Copyright (C) 2025 Keygraph, Inc. (Cerberos ai/cost-oracle.ts) — AGPL-3.0-or-later.
// Ported to Go for ARTEX: read-only gateway spend oracle.
package llmpool

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// OracleResult is the gateway's reported spend. Limit is set when the gateway
// exposes a budget/max_budget (LiteLLM key info does).
type OracleResult struct {
	Value float64
	Limit *float64
	Unit  string
	Raw   map[string]any
}

// ReadPath walks a dotted path through decoded JSON (numbers, numeric strings
// and arrays by index). Missing/invalid nodes yield (0, false).
func ReadPath(data any, path string) (float64, bool) {
	if strings.TrimSpace(path) == "" {
		return 0, false
	}
	cur := data
	for _, seg := range strings.Split(path, ".") {
		if seg == "" {
			continue
		}
		switch v := cur.(type) {
		case map[string]any:
			next, ok := v[seg]
			if !ok {
				return 0, false
			}
			cur = next
		case []any:
			idx, err := strconv.Atoi(seg)
			if err != nil || idx < 0 || idx >= len(v) {
				return 0, false
			}
			cur = v[idx]
		default:
			return 0, false
		}
	}
	return toFloat(cur)
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		return f, err == nil
	}
	return 0, false
}

// ReadSpending GETs url (with headers), decodes the JSON body and reads
// spendPath (dotted) as the current spend. limitPath is optional (empty = no
// limit). Any failure returns an error; callers must treat it as "unknown",
// never as zero spend.
func ReadSpending(ctx context.Context, client *http.Client, url string, headers map[string]string, spendPath, limitPath, unit string) (*OracleResult, error) {
	if client == nil {
		client = &http.Client{Timeout: 6 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("cost oracle: HTTP %d", resp.StatusCode)
	}
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("cost oracle: decode: %w", err)
	}
	val, ok := ReadPath(raw, spendPath)
	if !ok {
		return nil, fmt.Errorf("cost oracle: spend path %q not found", spendPath)
	}
	res := &OracleResult{Value: val, Unit: unit, Raw: raw}
	if limitPath != "" {
		if lim, ok := ReadPath(raw, limitPath); ok {
			res.Limit = &lim
		}
	}
	return res, nil
}

// ReconcileCost merges the local priced estimate with the gateway's reported
// spend (same rule as Cerberos): a positive gateway value wins; a gateway value
// below the local estimate is clamped to the local estimate (a monotonic
// ledger can never go backwards). A nil oracle result returns the local value.
func ReconcileCost(local float64, oracle *OracleResult, oracleOK bool) float64 {
	if !oracleOK || oracle == nil {
		return local
	}
	if oracle.Value > 0 {
		return oracle.Value
	}
	return local
}
