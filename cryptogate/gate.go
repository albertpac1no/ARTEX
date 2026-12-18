// Package cryptogate implements the six-gate crypto verifier ported from
// Cerberos (apps/worker/src/chimera/verifier).
//
// Copyright (C) 2025 Keygraph, Inc. — AGPL-3.0-or-later.
//
// Every finding gets six independently scored gates:
//
//	G1 poc-runner   — PoC against a fork pinned at the original block.
//	G2 latest-rerun — the same PoC at fork-block-number=latest.
//	G3 drift-report — storage slots touched between pinned/latest.
//	G4 bundle-sim   — eth_callBundle against a Flashbots-class relay.
//	G5 mev-pressure — the PoC after injecting top-N pending txs.
//	G6 gas-headroom — gas + tip stay under the operator cap.
//
// Results are advisory verification evidence: they never auto-verify an
// ARTEX finding. The caller records the report as a finding artifact.
package cryptogate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

type GateID string

const (
	G1 GateID = "G1"
	G2 GateID = "G2"
	G3 GateID = "G3"
	G4 GateID = "G4"
	G5 GateID = "G5"
	G6 GateID = "G6"
)

type GateStatus string

const (
	StatusPass       GateStatus = "pass"
	StatusFail       GateStatus = "fail"
	StatusDriftMinor GateStatus = "drift_minor"
	StatusSkip       GateStatus = "skip"
	StatusError      GateStatus = "error"
)

type GateResult struct {
	Gate         GateID     `json:"gate"`
	Status       GateStatus `json:"status"`
	Detail       string     `json:"detail"`
	ArtefactPath string     `json:"artefact_path,omitempty"`
	DurationMs   int64      `json:"duration_ms"`
}

type FindingRef struct {
	ID                string `json:"id"`
	Title             string `json:"title"`
	Domain            string `json:"domain,omitempty"`
	PinnedBlockNumber uint64 `json:"pinned_block_number"`
	LatestBlockNumber uint64 `json:"latest_block_number,omitempty"`
}

type ArmReadiness struct {
	Finding       FindingRef            `json:"finding"`
	Gates         map[GateID]GateStatus `json:"gates"`
	Score         int                   `json:"score"`
	BlockingGates []GateID              `json:"blocking_gates"`
	AdvisoryNotes []string              `json:"advisory_notes"`
}

var DefaultGateWeights = map[GateID]int{G1: 30, G2: 25, G3: 15, G4: 15, G5: 10, G6: 5}

func statusValue(s GateStatus) float64 {
	switch s {
	case StatusPass:
		return 1
	case StatusDriftMinor:
		return 0.5
	default:
		return 0
	}
}

// ComputeArmReadiness aggregates per-gate results: weighted average of status
// values (0..100), blocking gates G1/G4/G6 on fail, advisory notes for every
// non-pass gate.
func ComputeArmReadiness(finding FindingRef, results []GateResult, weights map[GateID]int) ArmReadiness {
	w := map[GateID]int{}
	for k, v := range DefaultGateWeights {
		w[k] = v
	}
	for k, v := range weights {
		w[k] = v
	}
	gates := map[GateID]GateStatus{G1: StatusSkip, G2: StatusSkip, G3: StatusSkip, G4: StatusSkip, G5: StatusSkip, G6: StatusSkip}
	for _, r := range results {
		gates[r.Gate] = r.Status
	}
	totalWeight, acc := 0, 0.0
	for id, weight := range w {
		totalWeight += weight
		acc += float64(weight) * statusValue(gates[id])
	}
	score := 0
	if totalWeight > 0 {
		score = int(math.Round(acc / float64(totalWeight) * 100))
	}
	blocking := []GateID{}
	if gates[G1] == StatusFail {
		blocking = append(blocking, G1)
	}
	if gates[G4] == StatusFail {
		blocking = append(blocking, G4)
	}
	if gates[G6] == StatusFail {
		blocking = append(blocking, G6)
	}
	advisories := []string{}
	for _, r := range results {
		if r.Status != StatusPass {
			advisories = append(advisories, fmt.Sprintf("%s %s: %s", r.Gate, r.Status, r.Detail))
		}
	}
	return ArmReadiness{Finding: finding, Gates: gates, Score: score, BlockingGates: blocking, AdvisoryNotes: advisories}
}

type FpInput struct {
	Readiness         ArmReadiness `json:"readiness"`
	SourceCount       int          `json:"source_count"`
	HasLlmExplanation bool         `json:"has_llm_explanation"`
}

type FpDecision struct {
	FindingID string `json:"finding_id"`
	Kept      bool   `json:"kept"`
	Reason    string `json:"reason"`
}

// FilterFalsePositives drops findings that failed/errored G1, or that came
// from a single analyzer with no LLM confirmation.
func FilterFalsePositives(items []FpInput) []FpDecision {
	out := make([]FpDecision, 0, len(items))
	for _, it := range items {
		switch it.Readiness.Gates[G1] {
		case StatusFail:
			out = append(out, FpDecision{it.Readiness.Finding.ID, false, "G1 failed (PoC did not reproduce at pinned block)"})
			continue
		case StatusSkip, StatusError:
			out = append(out, FpDecision{it.Readiness.Finding.ID, false, fmt.Sprintf("G1 %s (inconclusive — PoC gate did not execute cleanly)", it.Readiness.Gates[G1])})
			continue
		}
		if it.SourceCount <= 1 && !it.HasLlmExplanation {
			out = append(out, FpDecision{it.Readiness.Finding.ID, false, "singleton-tool finding with no LLM explanation"})
			continue
		}
		out = append(out, FpDecision{it.Readiness.Finding.ID, true, "kept"})
	}
	return out
}

// ToolResult is the outcome of one external command.
type ToolResult struct {
	Installed bool
	ExitCode  int
	Stdout    string
	Stderr    string
	TimedOut  bool
}

// Runner executes an external tool with a fixed argv (never a shell). It is an
// interface so gate tests can drive every branch deterministically.
type Runner interface {
	Run(ctx context.Context, command string, args []string, cwd string, env map[string]string, timeout time.Duration) ToolResult
}

// ExecRunner runs real binaries from PATH.
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, command string, args []string, cwd string, env map[string]string, timeout time.Duration) ToolResult {
	path, err := exec.LookPath(command)
	if err != nil {
		return ToolResult{Installed: false}
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(tctx, path, args...)
	if cwd != "" {
		cmd.Dir = cwd
	}
	cmd.Env = os.Environ()
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	res := ToolResult{Installed: true, Stdout: stdout.String(), Stderr: stderr.String()}
	if errors.Is(tctx.Err(), context.DeadlineExceeded) {
		res.TimedOut = true
		res.ExitCode = -1
		return res
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		res.ExitCode = exitErr.ExitCode()
	} else if err != nil {
		res.ExitCode = -1
		res.Stderr = res.Stderr + err.Error()
	}
	return res
}

// FetchFunc performs an HTTP POST (relay / RPC); injectable for tests.
type FetchFunc func(ctx context.Context, url string, headers map[string]string, body []byte, timeout time.Duration) (int, []byte, error)

// SlotRef identifies one storage slot to diff in G3.
type SlotRef struct {
	Contract string `json:"contract"`
	Slot     string `json:"slot"`
	Label    string `json:"label,omitempty"`
}

// FindingSpec is one finding input to the six-gate verifier.
type FindingSpec struct {
	Finding           FindingRef `json:"finding"`
	ProjectDir        string     `json:"project_dir,omitempty"`
	MatchTest         string     `json:"match_test,omitempty"`
	MatchContract     string     `json:"match_contract,omitempty"`
	ForkURL           string     `json:"fork_url,omitempty"`
	Slots             []SlotRef  `json:"slots,omitempty"`
	PendingTxs        []string   `json:"pending_txs,omitempty"`
	TxGasEstimates    []int64    `json:"tx_gas_estimates,omitempty"`
	SignedTxs         []string   `json:"signed_txs,omitempty"`
	SourceCount       int        `json:"source_count,omitempty"`
	HasLlmExplanation *bool      `json:"has_llm_explanation,omitempty"`
	FlashbotsAuth     string     `json:"-"`
}

// Config is one verifier run. OutputDir receives <gate>.json per finding and
// arm_readiness / verified_findings JSON at the end.
type Config struct {
	WorkspaceDir      string
	OutputDir         string
	Findings          []FindingSpec
	BundleSimRelayURL string
	MevPressureTopN   int
	BlockGasLimit     int64
	MaxGasPerTx       int64
	SkipNonG1         bool
	GateWeights       map[GateID]int
	GateTimeout       time.Duration
	Runner            Runner
	Fetch             FetchFunc
	Now               func() time.Time
}

type FPReport struct {
	GeneratedAt   string                           `json:"generated_at"`
	Readiness     []ArmReadiness                   `json:"readiness"`
	FpDecisions   []FpDecision                     `json:"fp_decisions"`
	Verified      []ArmReadiness                   `json:"verified_findings"`
	Gates         map[string]map[GateID]GateStatus `json:"gates"`
	VerifiedPaths map[string]string                `json:"-"`
}

var structuralLabelRe = regexp.MustCompile(`(?i)(paused|owner|role|admin|implementation|guardian|pendingOwner)`)
var forgeGasPassRe = regexp.MustCompile(`\[PASS\][^\n]*\(gas:\s*(\d+)\)`)
var forgeGasAnyRe = regexp.MustCompile(`\bgas:\s*(\d+)\b`)

// ExtractGasEstimatesFromForgeOutput parses gas figures from forge -vvvv stdout.
func ExtractGasEstimatesFromForgeOutput(stdout string) []int64 {
	out := []int64{}
	for _, m := range forgeGasPassRe.FindAllStringSubmatch(stdout, -1) {
		var n int64
		if _, err := fmt.Sscan(m[1], &n); err == nil && n > 0 {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		for _, m := range forgeGasAnyRe.FindAllStringSubmatch(stdout, -1) {
			var n int64
			if _, err := fmt.Sscan(m[1], &n); err == nil && n > 21000 {
				out = append(out, n)
			}
		}
	}
	return out
}

func forgeArgs(spec FindingSpec, pinned bool) []string {
	args := []string{"test", "--match-test", spec.MatchTest}
	if spec.MatchContract != "" {
		args = append(args, "--match-contract", spec.MatchContract)
	}
	args = append(args, "--fork-url", spec.ForkURL)
	if pinned {
		args = append(args, "--fork-block-number", fmt.Sprintf("%d", spec.Finding.PinnedBlockNumber))
	}
	args = append(args, "-vvvv")
	return args
}

func runGate(ctx context.Context, runner Runner, gate GateID, outputDir string, command string, args []string, cwd string, env map[string]string, timeout time.Duration) (ToolResult, GateResult) {
	start := time.Now()
	res := runner.Run(ctx, command, args, cwd, env, timeout)
	if !res.Installed {
		detail := command + " binary not installed"
		if gate == G1 || gate == G2 || gate == G5 {
			detail = command + " binary not installed"
		}
		return res, GateResult{Gate: gate, Status: StatusSkip, Detail: detail, DurationMs: time.Since(start).Milliseconds()}
	}
	if res.TimedOut {
		return res, GateResult{Gate: gate, Status: StatusError, Detail: fmt.Sprintf("%s %s timed out after %s", command, strings.Join(args, " "), timeout), DurationMs: time.Since(start).Milliseconds()}
	}
	return res, GateResult{Gate: gate, DurationMs: time.Since(start).Milliseconds()}
}

func writeGateArtefact(outputDir string, gate GateID, payload map[string]any) string {
	if outputDir == "" {
		return ""
	}
	if err := os.MkdirAll(outputDir, 0o700); err != nil {
		return ""
	}
	p := filepath.Join(outputDir, string(gate)+".json")
	b, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return ""
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		return ""
	}
	return p
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

var archiveRPCFailureMarkers = []string{
	"archive requests require", "historical state is not available", "missing trie node",
	"failed to get account", "block not found",
}

func looksLikeArchiveRPCFailure(res ToolResult) bool {
	blob := strings.ToLower(res.Stderr + "\n" + res.Stdout)
	for _, m := range archiveRPCFailureMarkers {
		if strings.Contains(blob, m) {
			return true
		}
	}
	return strings.Contains(blob, "403") && strings.Contains(blob, "fork")
}

func runG1(ctx context.Context, cfg *Config, spec FindingSpec, outputDir string) (GateResult, ToolResult) {
	res, r := runGate(ctx, cfg.Runner, G1, outputDir, "forge", forgeArgs(spec, true), spec.ProjectDir, nil, cfg.GateTimeout)
	if r.Status != "" {
		r.ArtefactPath = writeGateArtefact(outputDir, G1, map[string]any{"gate": G1, "status": r.Status, "detail": r.Detail})
		return r, res
	}
	note := ""
	if res.ExitCode != 0 && looksLikeArchiveRPCFailure(res) {
		// Pinned archive unavailable: retry at latest block, surfaced as an advisory.
		latest, r2 := runGate(ctx, cfg.Runner, G1, outputDir, "forge", forgeArgs(spec, false), spec.ProjectDir, nil, cfg.GateTimeout)
		if r2.Status == "" && latest.ExitCode == 0 {
			r.Status = StatusPass
			r.Detail = "pinned archive unavailable; G1 passed on latest-block fallback"
			note = "pinned_archive_unavailable: G1 passed on latest-block fallback"
			res = latest
		}
	}
	if r.Status == "" {
		if res.ExitCode == 0 {
			r.Status = StatusPass
			r.Detail = fmt.Sprintf("PoC reproduced at pinned block %d", spec.Finding.PinnedBlockNumber)
			if note != "" {
				r.Detail = note
			}
		} else {
			r.Status = StatusFail
			r.Detail = fmt.Sprintf("PoC failed at pinned block %d (exit %d)", spec.Finding.PinnedBlockNumber, res.ExitCode)
		}
	}
	r.ArtefactPath = writeGateArtefact(outputDir, G1, map[string]any{
		"gate": G1, "status": r.Status, "detail": r.Detail,
		"forge": map[string]any{"exit_code": res.ExitCode, "stdout": tail(res.Stdout, 8192), "stderr": tail(res.Stderr, 4096)},
	})
	return r, res
}

func runG2(ctx context.Context, cfg *Config, spec FindingSpec, outputDir string) GateResult {
	res, r := runGate(ctx, cfg.Runner, G2, outputDir, "forge", forgeArgs(spec, false), spec.ProjectDir, nil, cfg.GateTimeout)
	if r.Status == "" {
		if res.ExitCode == 0 {
			r.Status = StatusPass
			r.Detail = "PoC still works at latest block"
		} else {
			r.Status = StatusFail
			r.Detail = fmt.Sprintf("PoC failed at latest block (exit %d)", res.ExitCode)
		}
	}
	r.ArtefactPath = writeGateArtefact(outputDir, G2, map[string]any{
		"gate": G2, "status": r.Status, "detail": r.Detail, "match_test": spec.MatchTest, "fork_url": spec.ForkURL,
		"forge": map[string]any{"exit_code": res.ExitCode, "stdout": tail(res.Stdout, 8192), "stderr": tail(res.Stderr, 4096)},
	})
	return r
}

type slotDiff struct {
	Contract   string `json:"contract"`
	Slot       string `json:"slot"`
	Label      string `json:"label,omitempty"`
	Pinned     string `json:"pinned"`
	Latest     string `json:"latest"`
	Changed    bool   `json:"changed"`
	Structural bool   `json:"structural"`
}

func runG3(ctx context.Context, cfg *Config, spec FindingSpec, outputDir string) GateResult {
	start := time.Now()
	r := GateResult{Gate: G3}
	cast := func(contract, slot string, block uint64, latest bool) (string, *GateResult) {
		args := []string{"storage", contract, slot, "--rpc-url", spec.ForkURL}
		if !latest {
			args = append(args, "--block", fmt.Sprintf("%d", block))
		}
		res := cfg.Runner.Run(ctx, "cast", args, "", nil, cfg.GateTimeout)
		if !res.Installed {
			gr := GateResult{Gate: G3, Status: StatusSkip, Detail: "cast not installed; drift cannot be computed"}
			return "", &gr
		}
		if res.ExitCode != 0 {
			return "0x", nil
		}
		return strings.TrimSpace(res.Stdout), nil
	}
	diffs := []slotDiff{}
	for _, s := range spec.Slots {
		pv, skip := cast(s.Contract, s.Slot, spec.Finding.PinnedBlockNumber, false)
		if skip != nil {
			skip.DurationMs = time.Since(start).Milliseconds()
			skip.ArtefactPath = writeGateArtefact(outputDir, G3, map[string]any{"gate": G3, "status": skip.Status, "detail": skip.Detail})
			return *skip
		}
		lv, skip := cast(s.Contract, s.Slot, 0, true)
		if skip != nil {
			skip.DurationMs = time.Since(start).Milliseconds()
			skip.ArtefactPath = writeGateArtefact(outputDir, G3, map[string]any{"gate": G3, "status": skip.Status, "detail": skip.Detail})
			return *skip
		}
		changed := pv != lv
		diffs = append(diffs, slotDiff{Contract: s.Contract, Slot: s.Slot, Label: s.Label, Pinned: pv, Latest: lv, Changed: changed,
			Structural: changed && structuralLabelRe.MatchString(s.Label)})
	}
	changed, structural := 0, []string{}
	for _, d := range diffs {
		if d.Changed {
			changed++
			if d.Structural {
				if d.Label != "" {
					structural = append(structural, d.Label)
				} else {
					structural = append(structural, d.Slot)
				}
			}
		}
	}
	switch {
	case changed == 0:
		r.Status, r.Detail = StatusPass, "no storage drift between pinned and latest"
	case len(structural) == 0:
		r.Status, r.Detail = StatusDriftMinor, fmt.Sprintf("%d slot(s) drifted; none structural", changed)
	default:
		r.Status, r.Detail = StatusFail, fmt.Sprintf("%d structural slot(s) drifted (%s)", len(structural), strings.Join(structural, ", "))
	}
	r.DurationMs = time.Since(start).Milliseconds()
	r.ArtefactPath = writeGateArtefact(outputDir, G3, map[string]any{"gate": G3, "status": r.Status, "detail": r.Detail, "fork_url": spec.ForkURL,
		"pinned_block_number": spec.Finding.PinnedBlockNumber, "slots": diffs})
	return r
}

func callBundle(ctx context.Context, cfg *Config, relayURL string, signedTxs []string, auth string) (bool, string, map[string]any) {
	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "eth_callBundle",
		"params": []any{map[string]any{"txs": signedTxs, "blockNumber": "latest", "stateBlockNumber": "latest"}},
	})
	headers := map[string]string{"content-type": "application/json"}
	if auth != "" {
		headers["X-Flashbots-Signature"] = auth
	}
	status, raw, err := cfg.Fetch(ctx, relayURL, headers, body, cfg.GateTimeout)
	if err != nil {
		return false, "relay request error: " + err.Error(), nil
	}
	if status < 200 || status >= 300 {
		return false, fmt.Sprintf("relay HTTP %d", status), nil
	}
	var parsed struct {
		Result struct {
			Results []struct {
				Error  string `json:"error"`
				Revert string `json:"revert"`
			} `json:"results"`
		} `json:"result"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	var rawAny map[string]any
	_ = json.Unmarshal(raw, &rawAny)
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return false, "relay response parse error: " + err.Error(), rawAny
	}
	if parsed.Error != nil {
		return false, "relay error: " + parsed.Error.Message, rawAny
	}
	failed := 0
	for _, x := range parsed.Result.Results {
		if x.Error != "" || x.Revert != "" {
			failed++
		}
	}
	if failed > 0 {
		return false, fmt.Sprintf("%d/%d bundle txs failed", failed, len(parsed.Result.Results)), rawAny
	}
	return true, fmt.Sprintf("bundle simulated ok (%d txs)", len(parsed.Result.Results)), rawAny
}

func runG4(ctx context.Context, cfg *Config, spec FindingSpec, outputDir string, g1Status GateStatus) GateResult {
	start := time.Now()
	r := GateResult{Gate: G4}
	if len(spec.SignedTxs) == 0 {
		r.Status = StatusSkip
		if g1Status == StatusPass {
			r.Detail = "inconclusive: G1 passed but no signed PoC bundle for eth_callBundle (shadow signing not configured)"
		} else {
			r.Detail = "inconclusive: no signed PoC bundle provided"
		}
		r.DurationMs = time.Since(start).Milliseconds()
		r.ArtefactPath = writeGateArtefact(outputDir, G4, map[string]any{"gate": G4, "status": r.Status, "detail": r.Detail})
		return r
	}
	relay := cfg.BundleSimRelayURL
	ok, detail, raw := callBundle(ctx, cfg, relay, spec.SignedTxs, spec.FlashbotsAuth)
	r.Status = StatusFail
	if ok {
		r.Status = StatusPass
	}
	r.Detail = detail
	r.DurationMs = time.Since(start).Milliseconds()
	r.ArtefactPath = writeGateArtefact(outputDir, G4, map[string]any{"gate": G4, "status": r.Status, "detail": r.Detail, "raw": raw, "relay_url": relay})
	return r
}

func fetchPendingTxsFromRpc(ctx context.Context, cfg *Config, forkURL string, topN int) []string {
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"txpool_content","params":[]}`)
	status, raw, err := cfg.Fetch(ctx, forkURL, map[string]string{"content-type": "application/json"}, body, 8*time.Second)
	if err != nil || status < 200 || status >= 300 {
		return nil
	}
	var parsed struct {
		Result struct {
			Pending map[string]map[string]struct {
				Raw   string `json:"raw"`
				Input string `json:"input"`
			} `json:"pending"`
		} `json:"result"`
	}
	if json.Unmarshal(raw, &parsed) != nil {
		return nil
	}
	out := []string{}
	for _, byNonce := range parsed.Result.Pending {
		for _, tx := range byNonce {
			rawTx := tx.Raw
			if rawTx == "" {
				rawTx = tx.Input
			}
			if strings.HasPrefix(rawTx, "0x") && len(rawTx) > 10 {
				out = append(out, rawTx)
				if len(out) >= topN {
					return out
				}
			}
		}
	}
	return out
}

func runG5(ctx context.Context, cfg *Config, spec FindingSpec, outputDir string) GateResult {
	start := time.Now()
	r := GateResult{Gate: G5}
	topN := cfg.MevPressureTopN
	if topN <= 0 {
		topN = 25
	}
	pending := spec.PendingTxs
	if len(pending) == 0 {
		pending = fetchPendingTxsFromRpc(ctx, cfg, spec.ForkURL, topN)
	}
	if len(pending) > topN {
		pending = pending[:topN]
	}
	if len(pending) == 0 {
		r.Status = StatusSkip
		r.Detail = "inconclusive: no pending txs available (agent empty + RPC txpool unavailable); G5 cannot exercise pressure"
		r.DurationMs = time.Since(start).Milliseconds()
		r.ArtefactPath = writeGateArtefact(outputDir, G5, map[string]any{"gate": G5, "status": r.Status, "detail": r.Detail, "top_n": topN, "replayed_count": 0})
		return r
	}
	pendingJSON, _ := json.Marshal(pending)
	env := map[string]string{"CHIMERA_PENDING_TXS_JSON": string(pendingJSON), "CHIMERA_PENDING_TX_COUNT": fmt.Sprintf("%d", len(pending))}
	res, gr := runGate(ctx, cfg.Runner, G5, outputDir, "forge", forgeArgs(spec, false), spec.ProjectDir, env, cfg.GateTimeout)
	if gr.Status != "" {
		gr.DurationMs = time.Since(start).Milliseconds()
		gr.ArtefactPath = writeGateArtefact(outputDir, G5, map[string]any{"gate": G5, "status": gr.Status, "detail": gr.Detail})
		return gr
	}
	if res.ExitCode == 0 {
		r.Status = StatusPass
		r.Detail = fmt.Sprintf("PoC survived %d pending tx(s) ahead", len(pending))
	} else {
		r.Status = StatusFail
		r.Detail = fmt.Sprintf("PoC failed under MEV pressure (exit %d)", res.ExitCode)
	}
	r.DurationMs = time.Since(start).Milliseconds()
	r.ArtefactPath = writeGateArtefact(outputDir, G5, map[string]any{"gate": G5, "status": r.Status, "detail": r.Detail, "top_n": topN, "replayed_count": len(pending),
		"forge": map[string]any{"exit_code": res.ExitCode, "stderr": tail(res.Stderr, 2048)}})
	return r
}

func runG6(cfg *Config, spec FindingSpec, outputDir string, estimates []int64) GateResult {
	start := time.Now()
	r := GateResult{Gate: G6}
	blockLimit := cfg.BlockGasLimit
	if blockLimit <= 0 {
		blockLimit = 30_000_000
	}
	maxPerTx := cfg.MaxGasPerTx
	if maxPerTx <= 0 {
		maxPerTx = blockLimit
	}
	capGas := int64(math.Floor(float64(blockLimit) * 0.95))
	var total int64
	over := []int{}
	for i, g := range estimates {
		total += g
		if g > maxPerTx {
			over = append(over, i)
		}
	}
	switch {
	case len(estimates) == 0:
		r.Status, r.Detail = StatusSkip, "no gas estimates supplied"
	case total > capGas:
		r.Status, r.Detail = StatusFail, fmt.Sprintf("cumulative gas %d > 0.95 * block limit (%d)", total, capGas)
	case len(over) > 0:
		r.Status, r.Detail = StatusFail, fmt.Sprintf("%d tx(s) exceed operator max_gas_per_tx=%d", len(over), maxPerTx)
	default:
		mx := int64(0)
		for _, g := range estimates {
			if g > mx {
				mx = g
			}
		}
		r.Status = StatusPass
		r.Detail = fmt.Sprintf("gas %d fits in %d (block limit %d); per-tx max %d <= %d", total, capGas, blockLimit, mx, maxPerTx)
	}
	r.DurationMs = time.Since(start).Milliseconds()
	r.ArtefactPath = writeGateArtefact(outputDir, G6, map[string]any{"gate": G6, "status": r.Status, "detail": r.Detail,
		"block_gas_limit": blockLimit, "max_gas_per_tx": maxPerTx, "tx_gas_estimates": estimates, "total": total, "over_tx": over})
	return r
}

// Run executes the six gates for every finding in cfg.Findings and writes the
// aggregate report. Outputs are written under cfg.OutputDir (default
// <WorkspaceDir>/gates).
func Run(ctx context.Context, cfg Config) (*FPReport, error) {
	if cfg.Runner == nil {
		cfg.Runner = ExecRunner{}
	}
	if cfg.GateTimeout <= 0 {
		cfg.GateTimeout = 5 * time.Minute
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Fetch == nil {
		return nil, errors.New("cryptogate: Fetch is required")
	}
	if cfg.BundleSimRelayURL == "" {
		cfg.BundleSimRelayURL = "https://relay.flashbots.net"
	}
	gateRoot := cfg.OutputDir
	if gateRoot == "" {
		gateRoot = filepath.Join(cfg.WorkspaceDir, "gates")
	}
	report := &FPReport{Readiness: []ArmReadiness{}, FpDecisions: []FpDecision{}, Verified: []ArmReadiness{}, Gates: map[string]map[GateID]GateStatus{}}
	fpInputs := []FpInput{}
	for _, spec := range cfg.Findings {
		fid := spec.Finding.ID
		if fid == "" {
			return nil, errors.New("cryptogate: finding.id is required")
		}
		if strings.ContainsAny(fid, `/\`) || fid == "." || fid == ".." {
			return nil, fmt.Errorf("cryptogate: invalid finding id %q", fid)
		}
		outDir := filepath.Join(gateRoot, fid)
		if err := os.MkdirAll(outDir, 0o700); err != nil {
			return nil, err
		}
		results := []GateResult{}
		g1, g1Tool := runG1(ctx, &cfg, spec, outDir)
		results = append(results, g1)
		if !cfg.SkipNonG1 {
			results = append(results, runG2(ctx, &cfg, spec, outDir))
			results = append(results, runG3(ctx, &cfg, spec, outDir))
			results = append(results, runG4(ctx, &cfg, spec, outDir, g1.Status))
			results = append(results, runG5(ctx, &cfg, spec, outDir))
			est := spec.TxGasEstimates
			if len(est) == 0 && g1.Status == StatusPass {
				est = ExtractGasEstimatesFromForgeOutput(g1Tool.Stdout)
			}
			results = append(results, runG6(&cfg, spec, outDir, est))
		}
		readiness := ComputeArmReadiness(spec.Finding, results, cfg.GateWeights)
		if strings.Contains(g1.Detail, "pinned archive unavailable") {
			readiness.AdvisoryNotes = append([]string{"pinned_archive_unavailable: G1 passed on latest-block fallback"}, readiness.AdvisoryNotes...)
		}
		gateStatuses := map[GateID]GateStatus{}
		for k, v := range readiness.Gates {
			gateStatuses[k] = v
		}
		report.Gates[fid] = gateStatuses
		report.Readiness = append(report.Readiness, readiness)
		src := spec.SourceCount
		if src <= 0 {
			src = 1
		}
		llm := true
		if spec.HasLlmExplanation != nil {
			llm = *spec.HasLlmExplanation
		}
		fpInputs = append(fpInputs, FpInput{Readiness: readiness, SourceCount: src, HasLlmExplanation: llm})
	}
	report.FpDecisions = FilterFalsePositives(fpInputs)
	kept := map[string]bool{}
	for _, d := range report.FpDecisions {
		kept[d.FindingID] = d.Kept
	}
	for _, r := range report.Readiness {
		if kept[r.Finding.ID] {
			report.Verified = append(report.Verified, r)
		}
	}
	report.GeneratedAt = cfg.Now().UTC().Format(time.RFC3339)
	agg := map[string]any{"generated_at": report.GeneratedAt, "readiness": report.Readiness, "verified_findings": report.Verified, "fp_decisions": report.FpDecisions}
	if b, err := json.MarshalIndent(agg, "", "  "); err == nil {
		deliverables := filepath.Join(cfg.WorkspaceDir, "deliverables")
		if err := os.MkdirAll(deliverables, 0o700); err == nil {
			ar := filepath.Join(deliverables, "arm_readiness.json")
			vf := filepath.Join(deliverables, "verified_findings.json")
			if err := os.WriteFile(ar, b, 0o600); err == nil {
				_ = os.WriteFile(vf, b, 0o600)
				if report.VerifiedPaths == nil {
					report.VerifiedPaths = map[string]string{}
				}
				report.VerifiedPaths["arm_readiness"] = ar
				report.VerifiedPaths["verified_findings"] = vf
			}
		}
	}
	return report, nil
}

var _ = sync.Once{}
