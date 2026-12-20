package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

// TimeWindow is one absolute, half-open [Start, End) RoE window. Both bounds
// must be RFC3339 timestamps with an explicit offset (Z qualifies).
type TimeWindow struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

const (
	maxActionWindows    = 100
	maxActionWindowSpan = 366 * 24 * time.Hour
)

// ParsedWindow is a normalized UTC view of a TimeWindow.
type ParsedWindow struct {
	Start time.Time
	End   time.Time
}

// parseTimeWindow validates one window: explicit offset, parseable RFC3339,
// start < end, and bounded span.
func parseTimeWindow(w TimeWindow) (ParsedWindow, error) {
	s, err := time.Parse(time.RFC3339, strings.TrimSpace(w.Start))
	if err != nil {
		return ParsedWindow{}, fmt.Errorf("window start %q must be RFC3339 with an explicit timezone offset", w.Start)
	}
	e, err := time.Parse(time.RFC3339, strings.TrimSpace(w.End))
	if err != nil {
		return ParsedWindow{}, fmt.Errorf("window end %q must be RFC3339 with an explicit timezone offset", w.End)
	}
	if !s.Before(e) {
		return ParsedWindow{}, fmt.Errorf("window start %s must be before end %s", w.Start, w.End)
	}
	if e.Sub(s) > maxActionWindowSpan {
		return ParsedWindow{}, fmt.Errorf("window span exceeds 366 days")
	}
	return ParsedWindow{Start: s.UTC(), End: e.UTC()}, nil
}

func parseTimeWindows(list []TimeWindow, field string) ([]ParsedWindow, error) {
	if len(list) > maxActionWindows {
		return nil, fmt.Errorf("%s may contain at most %d entries", field, maxActionWindows)
	}
	out := make([]ParsedWindow, 0, len(list))
	for i, w := range list {
		pw, err := parseTimeWindow(w)
		if err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", field, i, err)
		}
		out = append(out, pw)
	}
	return out, nil
}

func inWindows(t time.Time, windows []ParsedWindow) bool {
	for _, w := range windows {
		if !t.Before(w.Start) && t.Before(w.End) {
			return true
		}
	}
	return false
}

// WindowState is the evaluated current state of a policy at one instant.
type WindowState struct {
	Allowed       bool       `json:"allowed"`
	Reason        string     `json:"reason"`
	NextAllowedAt *time.Time `json:"next_allowed_at"`
	CheckedAt     time.Time  `json:"checked_at"`
}

// EvaluateWindows evaluates the policy's time windows at now (converted to UTC).
// Blackout wins over authorized; an empty authorized list means unrestricted;
// an empty blackout list means no blackout. next_allowed_at is the earliest
// future instant that is inside an authorized window and outside any blackout,
// or nil when none exists.
func EvaluateWindows(authorized, blackout []TimeWindow, now time.Time) (allowed bool, reason string, next *time.Time, err error) {
	auth, err := parseTimeWindows(authorized, "authorized_windows")
	if err != nil {
		return false, "invalid_policy", nil, err
	}
	black, err := parseTimeWindows(blackout, "blackout_windows")
	if err != nil {
		return false, "invalid_policy", nil, err
	}
	t := now.UTC()
	allowedAt := func(u time.Time) (bool, string) {
		if inWindows(u, black) {
			return false, "blackout"
		}
		if len(auth) > 0 && !inWindows(u, auth) {
			return false, "outside_window"
		}
		return true, "authorized"
	}
	if ok, r := allowedAt(t); ok {
		return true, r, nil, nil
	}
	// The allowed set changes only at window boundaries; inspect every boundary
	// strictly after now plus now itself.
	candidates := []time.Time{}
	for _, w := range auth {
		if w.Start.After(t) {
			candidates = append(candidates, w.Start)
		}
		if w.End.After(t) {
			candidates = append(candidates, w.End)
		}
	}
	for _, w := range black {
		if w.Start.After(t) {
			candidates = append(candidates, w.Start)
		}
		if w.End.After(t) {
			candidates = append(candidates, w.End)
		}
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].Before(candidates[j]) })
	for _, c := range candidates {
		if !c.After(t) {
			continue
		}
		if ok, _ := allowedAt(c); ok {
			cc := c
			return false, allowedAtReason(t, black, auth), &cc, nil
		}
	}
	return false, allowedAtReason(t, black, auth), nil, nil
}

func allowedAtReason(t time.Time, black, auth []ParsedWindow) string {
	if inWindows(t, black) {
		return "blackout"
	}
	if len(auth) > 0 && !inWindows(t, auth) {
		return "outside_window"
	}
	return "authorized"
}

// WindowStateAt evaluates the policy at now.
func (p ActionPolicy) WindowStateAt(now time.Time) (WindowState, error) {
	ok, reason, next, err := EvaluateWindows(p.AuthorizedWindows, p.BlackoutWindows, now)
	if err != nil {
		return WindowState{Allowed: false, Reason: "invalid_policy", CheckedAt: now.UTC()}, err
	}
	return WindowState{Allowed: ok, Reason: reason, NextAllowedAt: next, CheckedAt: now.UTC()}, nil
}

// ActionPolicy is the typed destructive-action / scope policy of one task,
// ported from Cerberos's ScopeManifest fields. A zero value means no typed
// restriction (behaviour unchanged). It complements the free-text
// task_constraints and is read by the planner/worker via the action_policy tool
// and the constraint prompt block; the scan duration/USD caps are enforced by
// the budget gate.
type ActionPolicy struct {
	AllowCredentialSpray        bool         `json:"allow_credential_spray,omitempty"`
	MaxCredsSprayedPerHour      int          `json:"max_creds_sprayed_per_hour,omitempty"`
	AllowFoothold               bool         `json:"allow_foothold,omitempty"`
	AllowLateralMovement        bool         `json:"allow_lateral_movement,omitempty"`
	AllowOnChainBroadcast       bool         `json:"allow_onchain_broadcast,omitempty"`
	MaxTxValueUSD               float64      `json:"max_tx_value_usd,omitempty"`
	CustomerAuthorizationSigned bool         `json:"customer_authorization_signed,omitempty"`
	ForbidDeleteOperations      bool         `json:"forbid_delete_operations,omitempty"`
	ForbidMassPIIReads          bool         `json:"forbid_mass_pii_reads,omitempty"`
	MaxScanDurationHours        int          `json:"max_scan_duration_hours,omitempty"`
	MaxScanCostUSD              float64      `json:"max_scan_cost_usd,omitempty"`
	OneLiveAccountMax           int          `json:"one_live_account_max,omitempty"`
	AvoidPaidOrders             bool         `json:"avoid_paid_orders,omitempty"`
	C2Host                      string       `json:"c2_host,omitempty"`
	C2Ports                     []int        `json:"c2_ports,omitempty"`
	AllowOriginProbe            bool         `json:"allow_origin_probe,omitempty"`
	AllowCFBypass               bool         `json:"allow_cf_bypass,omitempty"`
	AuthorizedWindows           []TimeWindow `json:"authorized_windows,omitempty"`
	BlackoutWindows             []TimeWindow `json:"blackout_windows,omitempty"`
}

// IsZero reports whether the policy carries no restriction/flag at all.
func (p ActionPolicy) IsZero() bool {
	p2 := p
	p2.C2Ports = nil
	raw, _ := json.Marshal(p2)
	return string(raw) == "{}" && len(p.C2Ports) == 0
}

// Validate checks the typed fields. Zero values are always valid.
func (p ActionPolicy) Validate() error {
	if p.MaxCredsSprayedPerHour < 0 {
		return fmt.Errorf("max_creds_sprayed_per_hour must be >= 0")
	}
	if p.MaxTxValueUSD < 0 {
		return fmt.Errorf("max_tx_value_usd must be >= 0")
	}
	if p.MaxScanCostUSD < 0 {
		return fmt.Errorf("max_scan_cost_usd must be >= 0")
	}
	if p.MaxScanDurationHours < 0 {
		return fmt.Errorf("max_scan_duration_hours must be >= 0")
	}
	if p.OneLiveAccountMax < 0 {
		return fmt.Errorf("one_live_account_max must be >= 0")
	}
	host := strings.TrimSpace(p.C2Host)
	if host != "" {
		if strings.ContainsAny(host, " /\\\t\r\n") {
			return fmt.Errorf("c2_host must be a hostname or IP without scheme/path/spaces")
		}
		if net.ParseIP(host) == nil {
			for _, label := range strings.Split(host, ".") {
				if label == "" || len(label) > 63 {
					return fmt.Errorf("c2_host is not a valid hostname or IP")
				}
			}
		}
	}
	for _, port := range p.C2Ports {
		if port < 1 || port > 65535 {
			return fmt.Errorf("c2_ports must be between 1 and 65535")
		}
	}
	if _, err := parseTimeWindows(p.AuthorizedWindows, "authorized_windows"); err != nil {
		return err
	}
	if _, err := parseTimeWindows(p.BlackoutWindows, "blackout_windows"); err != nil {
		return err
	}
	return nil
}

// Summary renders the non-zero policy fields as a human-readable bullet list
// for the planner/worker prompt and the action_policy tool.
func (p ActionPolicy) Summary() string {
	if p.IsZero() {
		return ""
	}
	var lines []string
	add := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	if p.ForbidDeleteOperations {
		add("- Forbid destructive/delete operations (HTTP DELETE, rm, DROP TABLE, DELETE FROM) unless operator-approved.")
	}
	if p.ForbidMassPIIReads {
		add("- Forbid mass PII reads: read the minimum records needed to prove the issue.")
	}
	if p.AvoidPaidOrders {
		add("- Avoid paid orders / real payments; do not complete checkout unless explicitly allowed.")
	}
	if p.OneLiveAccountMax > 0 {
		add("- Create at most %d live account(s) per target; record accounts for cleanup.", p.OneLiveAccountMax)
	}
	if p.AllowCredentialSpray {
		if p.MaxCredsSprayedPerHour > 0 {
			add("- Credential spraying allowed, max %d credentials/hour.", p.MaxCredsSprayedPerHour)
		} else {
			add("- Credential spraying allowed.")
		}
	} else if p.MaxCredsSprayedPerHour > 0 {
		add("- Credential spraying limited to %d credentials/hour.", p.MaxCredsSprayedPerHour)
	}
	if !p.AllowFoothold {
		add("- No persistent foothold/backdoor: keep access proof non-persistent and clean up test uploads/accounts.")
	} else {
		add("- Foothold allowed (record cleanup steps).")
	}
	if !p.AllowLateralMovement {
		add("- No lateral movement beyond the assigned target scope.")
	}
	if p.AllowOnChainBroadcast {
		add("- On-chain broadcast allowed only with signed customer authorization and value <= $%.2f.", p.MaxTxValueUSD)
	} else {
		add("- On-chain broadcast disabled: simulate on fork / eth_call only.")
	}
	if p.MaxTxValueUSD > 0 {
		add("- Max transaction value: $%.2f.", p.MaxTxValueUSD)
	}
	if p.MaxScanDurationHours > 0 {
		add("- Max scan duration: %d hour(s) — budget gate wraps up when exceeded.", p.MaxScanDurationHours)
	}
	if p.MaxScanCostUSD > 0 {
		add("- Max scan cost: $%.2f — budget gate wraps up when exceeded.", p.MaxScanCostUSD)
	}
	if p.C2Host != "" {
		add("- C2/oob host: %s (ports %v).", p.C2Host, p.C2Ports)
	}
	if p.AllowOriginProbe {
		add("- Origin-IP probing allowed for in-scope apex domains (origin_discover).")
	}
	if p.AllowCFBypass {
		add("- Cloudflare challenge solving allowed for in-scope URLs (cf_fetch).")
	}
	if len(p.AuthorizedWindows) > 0 {
		add("- Authorized execution windows (half-open [start,end), timezone offsets as written): %s. Outside these windows target-facing work is refused and the task is auto-paused.", formatWindows(p.AuthorizedWindows))
	}
	if len(p.BlackoutWindows) > 0 {
		add("- Blackout windows (half-open [start,end); blackout always wins over authorized): %s.", formatWindows(p.BlackoutWindows))
	}
	if len(p.AuthorizedWindows) > 0 || len(p.BlackoutWindows) > 0 {
		add("- RoE time-window enforcement is server-side: target-facing tool calls outside the window return window_closed with the next allowed time; internal graph/fact reads remain available.")
	}
	return strings.Join(lines, "\n")
}

func formatWindows(list []TimeWindow) string {
	parts := make([]string, 0, len(list))
	for _, w := range list {
		parts = append(parts, "["+w.Start+" → "+w.End+")")
	}
	return strings.Join(parts, ", ")
}

// GetActionPolicy returns the task's policy, or the zero policy when unset.
func (s *ExplorationStore) GetActionPolicy() (ActionPolicy, error) {
	var p ActionPolicy
	if s == nil || s.db == nil {
		return p, nil
	}
	var raw []byte
	err := s.db.QueryRow(`SELECT policy FROM task_action_policy WHERE exploration_id=$1`, s.expID).Scan(&raw)
	if err == sql.ErrNoRows {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &p); err != nil {
			return ActionPolicy{}, err
		}
	}
	return p, nil
}

// GetActionPolicyByTask returns the policy of a task id (zero policy unset).
func (d *DB) GetActionPolicyByTask(taskID int64) (ActionPolicy, error) {
	var p ActionPolicy
	if d == nil || taskID <= 0 {
		return p, nil
	}
	var expID int64
	if err := d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&expID); err != nil {
		if err == sql.ErrNoRows {
			return p, nil
		}
		return p, err
	}
	return d.Exploration(expID).GetActionPolicy()
}

// SetActionPolicy upserts the task's policy after validation.
func (s *ExplorationStore) SetActionPolicy(p ActionPolicy, origin string) error {
	if err := p.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO task_action_policy(exploration_id, policy, origin, updated_at) VALUES($1,$2,$3,now())
ON CONFLICT (exploration_id) DO UPDATE SET policy=EXCLUDED.policy, origin=EXCLUDED.origin, updated_at=now()`, s.expID, string(raw), origin)
	return err
}
