// Mainnet-arm authorization gate and shadow-arm helpers.
//
// Ported from Cerberos apps/worker/src/chimera/arm/auth-gate.ts and
// shadow-broadcast.ts. Copyright (C) 2025 Keygraph, Inc. — AGPL-3.0-or-later.
//
// Mainnet broadcast stays OFF by default: it requires customer_authorization_signed,
// an existing authorization document, allow_onchain_broadcast, an arm-readiness
// score >= min_readiness_score (default 90) and a per-tx USD value within
// max_tx_value_usd. Shadow-arm simulation (anvil fork) never touches mainnet.
package cryptogate

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ArmConfig mirrors the scope.arm fields from the task ActionPolicy.
type ArmConfig struct {
	AllowOnChainBroadcast       bool
	CustomerAuthorizationSigned bool
	AuthorizationPath           string
	MaxTxValueUSD               float64
	MinReadinessScore           int
}

// ArmAuthDecision is the authorization outcome. Reason is one of:
// authorized, not_signed, broadcast_not_allowed, authorization_file_missing,
// readiness_too_low, tx_value_exceeds_cap.
type ArmAuthDecision struct {
	Authorized bool   `json:"authorized"`
	Reason     string `json:"reason"`
	Detail     string `json:"detail"`
	Mode       string `json:"mode"` // shadow | mainnet
}

// EvaluateArmAuthorization decides whether a mainnet-arm broadcast is allowed
// for a finding with the given readiness. Relative authorization paths resolve
// against cwd (the task workspace).
func EvaluateArmAuthorization(arm ArmConfig, readiness ArmReadiness, cwd string) ArmAuthDecision {
	if !arm.AllowOnChainBroadcast {
		return ArmAuthDecision{Authorized: false, Reason: "broadcast_not_allowed", Mode: "shadow",
			Detail: "action policy allow_onchain_broadcast is false; stay shadow-only (simulation on fork)"}
	}
	if !arm.CustomerAuthorizationSigned {
		return ArmAuthDecision{Authorized: false, Reason: "not_signed", Mode: "shadow", Detail: "action policy customer_authorization_signed is false"}
	}
	if arm.AuthorizationPath == "" {
		return ArmAuthDecision{Authorized: false, Reason: "authorization_file_missing", Mode: "shadow",
			Detail: "customer_authorization_signed=true but authorization path is empty"}
	}
	full := arm.AuthorizationPath
	if !filepath.IsAbs(full) {
		full = filepath.Join(cwd, full)
	}
	if st, err := os.Stat(full); err != nil || st.IsDir() {
		return ArmAuthDecision{Authorized: false, Reason: "authorization_file_missing", Mode: "shadow", Detail: "authorization file not found at " + full}
	}
	minScore := arm.MinReadinessScore
	if minScore <= 0 {
		minScore = 90
	}
	if readiness.Score < minScore {
		return ArmAuthDecision{Authorized: false, Reason: "readiness_too_low", Mode: "shadow",
			Detail: fmt.Sprintf("arm-readiness score %d < required %d", readiness.Score, minScore)}
	}
	return ArmAuthDecision{Authorized: true, Reason: "authorized", Mode: "mainnet", Detail: "authorized for mainnet-arm broadcast within value cap"}
}

// CheckTxValueCap enforces the per-tx USD cap (max_tx_value_usd; <=0 means the
// operator did not set a cap and mainnet stays shadow-only for value txs).
func CheckTxValueCap(arm ArmConfig, txValueUSD float64) ArmAuthDecision {
	if arm.MaxTxValueUSD <= 0 {
		return ArmAuthDecision{Authorized: false, Reason: "tx_value_exceeds_cap", Mode: "shadow", Detail: "max_tx_value_usd is not set; shadow-only"}
	}
	if txValueUSD > arm.MaxTxValueUSD {
		return ArmAuthDecision{Authorized: false, Reason: "tx_value_exceeds_cap", Mode: "shadow",
			Detail: fmt.Sprintf("tx value $%.2f exceeds operator max_tx_value_usd $%.2f", txValueUSD, arm.MaxTxValueUSD)}
	}
	return ArmAuthDecision{Authorized: true, Reason: "authorized", Mode: "mainnet", Detail: "within value cap"}
}

// ShadowArmInput drives the deterministic shadow-arm glue (anvil fork).
type ShadowArmInput struct {
	WorkspaceDir string
	FindingID    string
	ForkURL      string
	TxEnvelopes  []TxEnvelope
	Sign         func(ctx context.Context, rpcURL string, env TxEnvelope) (signedTx string, from string, err error)
	// StartFork starts an ephemeral anvil fork and returns its RPC URL plus a
	// stop function. Defaults to starting `anvil --fork-url ...`.
	StartFork func(ctx context.Context, forkURL string) (rpcURL string, stop func(), err error)
	RPC       func(ctx context.Context, rpcURL, method string, params ...any) (json.RawMessage, error)
	Now       func() time.Time
}

type TxEnvelope struct {
	To    string `json:"to"`
	Data  string `json:"data"`
	Value string `json:"value"`
}

type ShadowArmOutput struct {
	ForkRPCURL    string   `json:"fork_rpc_url"`
	OutputDir     string   `json:"output_dir"`
	TracePath     string   `json:"trace_path"`
	StateDiffPath string   `json:"state_diff_path"`
	CalldataPath  string   `json:"calldata_path"`
	SignedTxs     []string `json:"signed_txs"`
}

// RunShadowArm signs the PoC tx envelopes through the signer hook, funds the
// senders on the fork, sends each tx and captures callTracer + prestate diffs.
// It always targets the local fork RPC, never mainnet.
func RunShadowArm(ctx context.Context, in ShadowArmInput) (*ShadowArmOutput, error) {
	if in.FindingID == "" {
		return nil, fmt.Errorf("finding_id is required")
	}
	if in.Sign == nil || in.StartFork == nil || in.RPC == nil {
		return nil, fmt.Errorf("shadow arm requires sign, start_fork and rpc hooks")
	}
	outDir := filepath.Join(in.WorkspaceDir, "shadow_arm", in.FindingID)
	if _, err := resolveUnder(in.WorkspaceDir, outDir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return nil, err
	}
	rpcURL, stop, err := in.StartFork(ctx, in.ForkURL)
	if err != nil {
		return nil, err
	}
	defer stop()
	signed := make([]string, 0, len(in.TxEnvelopes))
	senders := map[string]bool{}
	for _, env := range in.TxEnvelopes {
		raw, from, err := in.Sign(ctx, rpcURL, env)
		if err != nil {
			return nil, err
		}
		signed = append(signed, raw)
		senders[from] = true
	}
	for sender := range senders {
		if _, err := in.RPC(ctx, rpcURL, "anvil_setBalance", sender, "0x56bc75e2d63100000"); err != nil {
			return nil, err
		}
	}
	traces := make([]json.RawMessage, 0, len(signed))
	diffs := make([]json.RawMessage, 0, len(signed))
	for _, raw := range signed {
		var h string
		res, err := in.RPC(ctx, rpcURL, "eth_sendRawTransaction", raw)
		if err != nil {
			return nil, err
		}
		if json.Unmarshal(res, &h) != nil || h == "" {
			return nil, fmt.Errorf("eth_sendRawTransaction returned no hash")
		}
		tr, err := in.RPC(ctx, rpcURL, "debug_traceTransaction", h, map[string]any{"tracer": "callTracer"})
		if err != nil {
			return nil, err
		}
		d, err := in.RPC(ctx, rpcURL, "debug_traceTransaction", h, map[string]any{"tracer": "prestateTracer", "tracerConfig": map[string]any{"diffMode": true}})
		if err != nil {
			return nil, err
		}
		traces = append(traces, tr)
		diffs = append(diffs, d)
	}
	now := time.Now()
	if in.Now != nil {
		now = in.Now()
	}
	gen := now.UTC().Format(time.RFC3339)
	tracePath := filepath.Join(outDir, "trace.json")
	diffPath := filepath.Join(outDir, "state-diff.json")
	calldataPath := filepath.Join(outDir, "calldata.txt")
	if b, _ := json.MarshalIndent(map[string]any{"generated_at": gen, "traces": traces}, "", "  "); true {
		if err := os.WriteFile(tracePath, b, 0o600); err != nil {
			return nil, err
		}
	}
	if b, _ := json.MarshalIndent(map[string]any{"generated_at": gen, "state_diffs": diffs}, "", "  "); true {
		if err := os.WriteFile(diffPath, b, 0o600); err != nil {
			return nil, err
		}
	}
	if err := os.WriteFile(calldataPath, []byte(strings.Join(signed, "\n")+"\n"), 0o600); err != nil {
		return nil, err
	}
	return &ShadowArmOutput{ForkRPCURL: rpcURL, OutputDir: outDir, TracePath: tracePath, StateDiffPath: diffPath, CalldataPath: calldataPath, SignedTxs: signed}, nil
}

func resolveUnder(root, p string) (string, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	if realRoot, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = realRoot
	}
	abs := p
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(absRoot, p)
	}
	abs = filepath.Clean(abs)
	if abs != absRoot {
		rel, err := filepath.Rel(absRoot, abs)
		if err != nil || rel == ".." || len(rel) > 2 && rel[:3] == ".."+string(filepath.Separator) {
			return "", fmt.Errorf("path escapes workspace: %s", p)
		}
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		if real != absRoot {
			rel, err := filepath.Rel(absRoot, real)
			if err != nil || rel == ".." || len(rel) > 2 && rel[:3] == ".."+string(filepath.Separator) {
				return "", fmt.Errorf("symlink escapes workspace: %s", p)
			}
		}
	}
	return abs, nil
}

var _ = big.NewInt
