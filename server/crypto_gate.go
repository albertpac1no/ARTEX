package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/cryptogate"
	"github.com/Autumn-27/artex/egress"
	actool "github.com/Autumn-27/norma/tool"
)

func cryptoGateHTTPFetch(ctx context.Context, url string, headers map[string]string, body []byte, timeout time.Duration) (int, []byte, error) {
	base := &http.Transport{Proxy: http.ProxyFromEnvironment}
	client := &http.Client{Timeout: timeout, Transport: egress.Current().Transport("crypto_gate_check", base)}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, raw, nil
}

// resolveTaskWorkspacePath confines p (relative or absolute) to the task
// workspace root. The root is created if missing.
func resolveTaskWorkspacePath(root, p string) (string, error) {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	rel := strings.TrimSpace(p)
	if filepath.IsAbs(rel) {
		conf, err := resolveWithinRoot(root, rel, true)
		if err != nil {
			return "", fmt.Errorf("path %q is outside the task workspace", p)
		}
		return conf.realPath, nil
	}
	conf, err := resolveWithinRoot(root, rel, false)
	if err != nil {
		return "", fmt.Errorf("path %q is outside the task workspace: %v", p, err)
	}
	return conf.realPath, nil
}

func (s *Server) toolCryptoGateCheck() actool.CoreTool {
	return wrTool("crypto_gate_check",
		"Run the six-gate crypto verifier (Cerberos port) for one or more on-chain findings: G1 pinned-block PoC re-run (forge test --fork-url ... --fork-block-number N), G2 latest-block re-run, G3 storage-slot drift (cast storage pinned vs latest; structural slots paused/owner/role/admin/implementation/guardian fail), G4 Flashbots-class eth_callBundle simulation of signed_txs, G5 MEV-pressure replay with top-N pending txs, G6 gas headroom (cumulative <= 95% block gas limit and per-tx <= max_gas_per_tx). Aggregates an arm-readiness score (0-100) with fp-filter (G4/G5 are simulation only — nothing is broadcast). Writes <workspace>/gates/<finding>/G*.json and deliverables/arm_readiness.json, and when finding_id is given attaches the verdict as a finding artifact kind 'gate_report' (supporting evidence only: never auto-verifies the finding). forge/cast must be installed in the panel for G1/G2/G3/G5; missing binaries yield status 'skip'. mainnet-arm authorization (action policy allow_onchain_broadcast + customer_authorization_signed + max_tx_value_usd) is evaluated and returned, shadow-only unless all preconditions hold.",
		objSchema(map[string]any{
			"findings": map[string]any{
				"type":        "array",
				"description": "finding specs to verify",
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"finding_ref":         strParam("finding identifier, e.g. C-01"),
						"title":               strParam("human label"),
						"domain":              strParam("exploit domain"),
						"pinned_block":        map[string]any{"type": "integer", "description": "block the PoC was authored against"},
						"project_dir":         strParam("Foundry project dir inside the task workspace (relative or absolute inside workspace)"),
						"match_test":          strParam("forge --match-test selector"),
						"match_contract":      strParam("optional forge --match-contract"),
						"fork_url":            strParam("RPC URL the fork uses (send to egress allowlisted targets)"),
						"slots":               map[string]any{"type": "array", "items": map[string]any{"type": "object", "properties": map[string]any{"contract": strParam("contract address"), "slot": strParam("hex slot"), "label": strParam("optional label (paused/owner/role/... = structural)")}}},
						"pending_txs":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"signed_txs":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"tx_gas_estimates":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
						"source_count":        map[string]any{"type": "integer", "description": "how many analyzers/agents surfaced the finding (default 1)"},
						"has_llm_explanation": map[string]any{"type": "boolean"},
					},
					"required": []any{"finding_ref", "fork_url", "match_test"},
				},
			},
			"finding_id":           map[string]any{"type": "integer", "description": "optional standalone finding record id to attach the gate_report artifact to"},
			"bundle_sim_relay_url": strParam("optional eth_callBundle relay URL (default https://relay.flashbots.net)"),
			"mev_pressure_top_n":   map[string]any{"type": "integer"},
			"block_gas_limit":      map[string]any{"type": "integer"},
			"max_gas_per_tx":       map[string]any{"type": "integer"},
			"skip_non_g1":          map[string]any{"type": "boolean", "description": "only run G1 (cheap smoke)"},
		}, "findings"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID <= 0 {
				return actool.Errorf("crypto_gate_check requires a task run context (it writes under the task workspace)"), nil
			}
			var args struct {
				Findings []struct {
					FindingRef        string               `json:"finding_ref"`
					Title             string               `json:"title"`
					Domain            string               `json:"domain"`
					PinnedBlock       uint64               `json:"pinned_block"`
					ProjectDir        string               `json:"project_dir"`
					MatchTest         string               `json:"match_test"`
					MatchContract     string               `json:"match_contract"`
					ForkURL           string               `json:"fork_url"`
					Slots             []cryptogate.SlotRef `json:"slots"`
					PendingTxs        []string             `json:"pending_txs"`
					SignedTxs         []string             `json:"signed_txs"`
					TxGasEstimates    []int64              `json:"tx_gas_estimates"`
					SourceCount       int                  `json:"source_count"`
					HasLlmExplanation *bool                `json:"has_llm_explanation"`
				} `json:"findings"`
				FindingID         int64  `json:"finding_id"`
				BundleSimRelayURL string `json:"bundle_sim_relay_url"`
				MevPressureTopN   int    `json:"mev_pressure_top_n"`
				BlockGasLimit     int64  `json:"block_gas_limit"`
				MaxGasPerTx       int64  `json:"max_gas_per_tx"`
				SkipNonG1         bool   `json:"skip_non_g1"`
				FlashbotsAuth     string `json:"flashbots_auth"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf("invalid crypto_gate_check arguments: " + err.Error()), nil
			}
			if len(args.Findings) == 0 {
				return actool.Errorf("crypto_gate_check: findings must contain at least one finding spec"), nil
			}
			task := s.m.ResolveTask(strconv.FormatInt(ri.TaskID, 10))
			if task == nil {
				return actool.Errorf(fmt.Sprintf("crypto_gate_check: task %d not found", ri.TaskID)), nil
			}
			root := filepath.Join(s.m.dir, "tasks", strconv.FormatInt(ri.TaskID, 10))
			if err := os.MkdirAll(root, 0o700); err != nil {
				return actool.Errorf("crypto_gate_check: workspace: " + err.Error()), nil
			}
			specs := make([]cryptogate.FindingSpec, 0, len(args.Findings))
			for _, f := range args.Findings {
				spec := cryptogate.FindingSpec{
					Finding:           cryptogate.FindingRef{ID: strings.TrimSpace(f.FindingRef), Title: f.Title, Domain: f.Domain, PinnedBlockNumber: f.PinnedBlock},
					MatchTest:         strings.TrimSpace(f.MatchTest),
					MatchContract:     strings.TrimSpace(f.MatchContract),
					ForkURL:           strings.TrimSpace(f.ForkURL),
					Slots:             f.Slots,
					PendingTxs:        f.PendingTxs,
					SignedTxs:         f.SignedTxs,
					TxGasEstimates:    f.TxGasEstimates,
					SourceCount:       f.SourceCount,
					HasLlmExplanation: f.HasLlmExplanation,
				}
				if spec.Finding.ID == "" {
					return actool.Errorf("crypto_gate_check: every finding needs a finding_ref"), nil
				}
				if spec.ForkURL == "" {
					return actool.Errorf("crypto_gate_check: every finding needs a fork_url"), nil
				}
				if !strings.HasPrefix(spec.ForkURL, "http://") && !strings.HasPrefix(spec.ForkURL, "https://") {
					return actool.Errorf("crypto_gate_check: fork_url must be http(s)"), nil
				}
				if spec.MatchTest == "" {
					spec.MatchTest = spec.Finding.ID
				}
				if f.ProjectDir != "" {
					resolved, err := resolveTaskWorkspacePath(root, f.ProjectDir)
					if err != nil {
						return actool.Errorf("crypto_gate_check: project_dir: " + err.Error()), nil
					}
					spec.ProjectDir = resolved
				} else {
					spec.ProjectDir = root
				}
				spec.FlashbotsAuth = strings.TrimSpace(args.FlashbotsAuth)
				specs = append(specs, spec)
			}
			if args.FindingID > 0 {
				if err := s.agentFindingTrafficAccess(ctx, args.FindingID, true); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				f, err := s.m.pg.GetFinding(args.FindingID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if f == nil {
					return actool.Errorf("finding not found"), nil
				}
				if err := s.findingReportWritableByCaller(ctx, f); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			runner := s.gateRunner
			if runner == nil {
				runner = cryptogate.ExecRunner{}
			}
			fetch := s.gateFetch
			if fetch == nil {
				fetch = cryptoGateHTTPFetch
			}
			cfg := cryptogate.Config{
				WorkspaceDir:      root,
				Findings:          specs,
				BundleSimRelayURL: strings.TrimSpace(args.BundleSimRelayURL),
				MevPressureTopN:   args.MevPressureTopN,
				BlockGasLimit:     args.BlockGasLimit,
				MaxGasPerTx:       args.MaxGasPerTx,
				SkipNonG1:         args.SkipNonG1,
				Runner:            runner,
				Fetch:             fetch,
			}
			rep, err := cryptogate.Run(ctx, cfg)
			if err != nil {
				return actool.Errorf("crypto_gate_check: " + err.Error()), nil
			}
			policy, _ := task.Store.GetActionPolicy()
			if rep.VerifiedPaths == nil {
				rep.VerifiedPaths = map[string]string{}
			}
			armReportPath := rep.VerifiedPaths["arm_readiness"]
			bundlePath := rep.VerifiedPaths["verified_findings"]
			reportBytes, _ := json.Marshal(map[string]any{
				"generated_at": rep.GeneratedAt, "readiness": rep.Readiness, "verified_findings": rep.Verified, "fp_decisions": rep.FpDecisions, "gates": rep.Gates,
			})
			out := map[string]any{
				"generated_at":       rep.GeneratedAt,
				"readiness":          rep.Readiness,
				"verified_findings":  rep.Verified,
				"fp_decisions":       rep.FpDecisions,
				"gates":              rep.Gates,
				"arm_readiness_path": armReportPath,
				"artifacts_note":     "gate verdicts are supporting evidence; they never auto-verify an ARTEX finding",
			}
			// Mainnet-arm authorization evaluation: shadow unless every precondition holds.
			armDecisions := map[string]cryptogate.ArmAuthDecision{}
			armCfg := cryptogate.ArmConfig{
				AllowOnChainBroadcast:       policy.AllowOnChainBroadcast,
				CustomerAuthorizationSigned: policy.CustomerAuthorizationSigned,
				MaxTxValueUSD:               policy.MaxTxValueUSD,
			}
			for _, r := range rep.Readiness {
				d := cryptogate.EvaluateArmAuthorization(armCfg, r, root)
				if d.Authorized && policy.MaxTxValueUSD <= 0 {
					d = cryptogate.ArmAuthDecision{Authorized: false, Reason: "tx_value_exceeds_cap", Mode: "shadow", Detail: "max_tx_value_usd is not set; shadow-only"}
				}
				armDecisions[r.Finding.ID] = d
			}
			out["arm_authorization"] = armDecisions
			if args.FindingID > 0 && len(reportBytes) > 0 {
				store := s.evidenceStore()
				art, created, aerr := store.PutArtifact(ctx, ri.TaskID, args.FindingID, "gate_report", "application/json", "gate_report.json", "six-gate verifier verdict (supporting evidence)", bytes.NewReader(reportBytes))
				if aerr != nil {
					out["artifact_error"] = aerr.Error()
				} else {
					out["artifact"] = map[string]any{"id": art.ID, "kind": art.Kind, "filename": art.Filename, "created": created, "sha256": art.SHA256}
				}
			}
			_ = bundlePath
			return jsonResult(out)
		})
}

func (s *Server) seedCryptoGateCheck() error {
	t := s.toolCryptoGateCheck()
	schema, _ := json.Marshal(t.InputSchema())
	return s.m.pg.SeedTool(t.Name(), t.Description(), schema, json.RawMessage(`["planner","pentest","worker"]`))
}
