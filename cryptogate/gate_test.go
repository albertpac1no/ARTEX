package cryptogate

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeRunner struct {
	mu    sync.Mutex
	calls []string
	fn    func(command string, args []string, env map[string]string) ToolResult
}

func (f *fakeRunner) Run(ctx context.Context, command string, args []string, cwd string, env map[string]string, timeout time.Duration) ToolResult {
	f.mu.Lock()
	f.calls = append(f.calls, command+" "+strings.Join(args, " "))
	f.mu.Unlock()
	if f.fn == nil {
		return ToolResult{Installed: false}
	}
	return f.fn(command, args, env)
}

func TestComputeArmReadiness(t *testing.T) {
	finding := FindingRef{ID: "C-01", Title: "drain", PinnedBlockNumber: 100}
	allPass := []GateResult{{Gate: G1, Status: StatusPass}, {Gate: G2, Status: StatusPass}, {Gate: G3, Status: StatusPass}, {Gate: G4, Status: StatusPass}, {Gate: G5, Status: StatusPass}, {Gate: G6, Status: StatusPass}}
	r := ComputeArmReadiness(finding, allPass, nil)
	if r.Score != 100 || len(r.BlockingGates) != 0 || len(r.AdvisoryNotes) != 0 {
		t.Fatalf("all pass: %+v", r)
	}
	r2 := ComputeArmReadiness(finding, []GateResult{{Gate: G1, Status: StatusFail}, {Gate: G2, Status: StatusPass}}, nil)
	if r2.Score >= r.Score || r2.Score < 0 || r2.Score > 100 {
		t.Fatalf("score not bounded/monotonic: %d vs %d", r2.Score, r.Score)
	}
	if len(r2.BlockingGates) != 1 || r2.BlockingGates[0] != G1 {
		t.Fatalf("G1 fail must block: %+v", r2.BlockingGates)
	}
	for _, g := range []GateID{G4, G6} {
		rr := ComputeArmReadiness(finding, []GateResult{{Gate: g, Status: StatusFail}}, nil)
		if len(rr.BlockingGates) != 1 || rr.BlockingGates[0] != g {
			t.Fatalf("%s fail must block: %+v", g, rr.BlockingGates)
		}
	}
	drift := ComputeArmReadiness(finding, []GateResult{{Gate: G1, Status: StatusPass}, {Gate: G2, Status: StatusPass}, {Gate: G3, Status: StatusDriftMinor}, {Gate: G4, Status: StatusPass}, {Gate: G5, Status: StatusPass}, {Gate: G6, Status: StatusPass}}, nil)
	if drift.Score != 93 || len(drift.BlockingGates) != 0 || len(drift.AdvisoryNotes) != 1 {
		t.Fatalf("drift_minor: %+v", drift)
	}
	if got := ComputeArmReadiness(finding, nil, nil).Score; got != 0 {
		t.Fatalf("empty score = %d", got)
	}
	if got := ComputeArmReadiness(finding, allPass, map[GateID]int{G5: 0}).Score; got != 100 {
		t.Fatalf("zero-weight override = %d", got)
	}
}

func TestFilterFalsePositives(t *testing.T) {
	mk := func(id string, g1 GateStatus) ArmReadiness {
		gates := map[GateID]GateStatus{G1: g1, G2: StatusSkip, G3: StatusSkip, G4: StatusSkip, G5: StatusSkip, G6: StatusSkip}
		return ArmReadiness{Finding: FindingRef{ID: id}, Gates: gates}
	}
	out := FilterFalsePositives([]FpInput{
		{Readiness: mk("fail", StatusFail), SourceCount: 3, HasLlmExplanation: true},
		{Readiness: mk("skip", StatusSkip), SourceCount: 3, HasLlmExplanation: true},
		{Readiness: mk("err", StatusError), SourceCount: 3, HasLlmExplanation: true},
		{Readiness: mk("single", StatusPass), SourceCount: 1, HasLlmExplanation: false},
		{Readiness: mk("single-llm", StatusPass), SourceCount: 1, HasLlmExplanation: true},
		{Readiness: mk("multi", StatusPass), SourceCount: 2},
	})
	want := map[string]bool{"fail": false, "skip": false, "err": false, "single": false, "single-llm": true, "multi": true}
	for _, d := range out {
		if want[d.FindingID] != d.Kept {
			t.Errorf("%s kept=%v want %v (%s)", d.FindingID, d.Kept, want[d.FindingID], d.Reason)
		}
	}
}

func TestExtractGasEstimates(t *testing.T) {
	out := ExtractGasEstimatesFromForgeOutput("[PASS] test_drain() (gas: 123456)\n[PASS] test_other() (gas: 500)")
	if len(out) != 2 || out[0] != 123456 || out[1] != 500 {
		t.Fatalf("pass gas = %v", out)
	}
	out = ExtractGasEstimatesFromForgeOutput("tx gas: 70000 and gas: 15000")
	if len(out) != 1 || out[0] != 70000 {
		t.Fatalf("fallback gas = %v", out)
	}
}

func TestRunSixGatesPassAndArtifacts(t *testing.T) {
	runner := &fakeRunner{fn: func(command string, args []string, env map[string]string) ToolResult {
		switch command {
		case "forge":
			if env["CHIMERA_PENDING_TX_COUNT"] != "" {
				return ToolResult{Installed: true, ExitCode: 0, Stdout: "[PASS]"}
			}
			return ToolResult{Installed: true, ExitCode: 0, Stdout: "[PASS] test_drain() (gas: 120000)\n[PASS] test_steal() (gas: 90000)"}
		case "cast":
			// First call per slot is pinned, second is latest.
			if containsArg(args, "--block") {
				return ToolResult{Installed: true, ExitCode: 0, Stdout: "0x01"}
			}
			return ToolResult{Installed: true, ExitCode: 0, Stdout: "0x01"}
		}
		return ToolResult{Installed: false}
	}}
	var fetched []string
	fetch := func(ctx context.Context, url string, headers map[string]string, body []byte, timeout time.Duration) (int, []byte, error) {
		fetched = append(fetched, url)
		if strings.Contains(string(body), "eth_callBundle") {
			return 200, []byte(`{"jsonrpc":"2.0","id":1,"result":{"results":[{"gasUsed":21000}]}}`), nil
		}
		return 200, []byte(`{"jsonrpc":"2.0","id":1,"result":{"pending":{"0xabc":{"0x1":{"raw":"0xdeadbeefdeadbeefdead"}}}}}`), nil
	}
	ws := t.TempDir()
	run := func() *FPReport {
		rep, err := Run(context.Background(), Config{
			WorkspaceDir: ws,
			Findings: []FindingSpec{{
				Finding:    FindingRef{ID: "C-01", Title: "Drain", PinnedBlockNumber: 100},
				ProjectDir: ws + "/proj", MatchTest: "test_drain", ForkURL: "https://rpc.example",
				Slots:     []SlotRef{{Contract: "0x1", Slot: "0x0", Label: "totalSupply"}},
				SignedTxs: []string{"0xdead"}, SourceCount: 2,
			}},
			Runner: runner, Fetch: fetch,
			Now: func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) },
		})
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	rep := run()
	if len(rep.Readiness) != 1 || rep.Readiness[0].Score != 100 || len(rep.Verified) != 1 {
		t.Fatalf("readiness=%+v verified=%d", rep.Readiness, len(rep.Verified))
	}
	if _, err := osStat(ws + "/gates/C-01/G1.json"); err != nil {
		t.Fatalf("G1 artefact missing: %v", err)
	}
	if _, err := osStat(ws + "/gates/C-01/G4.json"); err != nil {
		t.Fatalf("G4 artefact missing: %v", err)
	}
	if _, err := osStat(ws + "/deliverables/arm_readiness.json"); err != nil {
		t.Fatalf("arm_readiness missing: %v", err)
	}
	if len(fetched) < 2 {
		t.Fatalf("expected relay + txpool fetch, got %v", fetched)
	}
	// Verify env var for pending txs was passed to forge.
	foundPending := false
	for _, c := range runner.calls {
		if strings.Contains(c, "forge test") && strings.Contains(c, "--fork-url https://rpc.example -vvvv") {
			foundPending = true
		}
	}
	if !foundPending {
		t.Fatalf("forge calls = %v", runner.calls)
	}
}

func TestRunSixGatesFailuresAndArchiveFallback(t *testing.T) {
	// G1 archive failure falls back to latest block and passes with advisory.
	runner := &fakeRunner{fn: func(command string, args []string, env map[string]string) ToolResult {
		if command == "forge" {
			if containsArg(args, "--fork-block-number") {
				return ToolResult{Installed: true, ExitCode: 1, Stderr: "archive requests require an archive node"}
			}
			return ToolResult{Installed: true, ExitCode: 0, Stdout: "[PASS] test_drain() (gas: 40000000)"}
		}
		if command == "cast" {
			if containsArg(args, "--block") {
				return ToolResult{Installed: true, ExitCode: 0, Stdout: "0x01"}
			}
			return ToolResult{Installed: true, ExitCode: 0, Stdout: "0x02"}
		}
		return ToolResult{Installed: false}
	}}
	fetch := func(ctx context.Context, url string, headers map[string]string, body []byte, timeout time.Duration) (int, []byte, error) {
		if strings.Contains(string(body), "eth_callBundle") {
			return 200, []byte(`{"result":{"results":[{"error":"revert"}]}}`), nil
		}
		return 200, []byte(`{"result":{"pending":{}}}`), nil
	}
	ws := t.TempDir()
	rep, err := Run(context.Background(), Config{
		WorkspaceDir: ws,
		Findings: []FindingSpec{{
			Finding:   FindingRef{ID: "GOV-05", Title: "gov", PinnedBlockNumber: 100},
			MatchTest: "test_drain", ForkURL: "https://rpc.example",
			Slots:     []SlotRef{{Contract: "0x1", Slot: "0x1", Label: "paused"}},
			SignedTxs: []string{"0xdead"}, SourceCount: 1, HasLlmExplanation: boolPtr(false),
		}},
		Runner: runner, Fetch: fetch,
	})
	if err != nil {
		t.Fatal(err)
	}
	r := rep.Readiness[0]
	if r.Gates[G1] != StatusPass {
		t.Fatalf("G1 fallback should pass: %+v", r.Gates)
	}
	if len(r.AdvisoryNotes) == 0 || !strings.Contains(strings.Join(r.AdvisoryNotes, "|"), "pinned_archive_unavailable") {
		t.Fatalf("fallback advisory missing: %+v", r.AdvisoryNotes)
	}
	if r.Gates[G3] != StatusFail {
		t.Fatalf("structural drift should fail G3: %+v", r.Gates)
	}
	if r.Gates[G4] != StatusFail || r.Gates[G5] != StatusSkip || r.Gates[G6] != StatusFail {
		t.Fatalf("gates = %+v", r.Gates)
	}
	if len(r.BlockingGates) != 2 {
		t.Fatalf("blocking = %+v", r.BlockingGates)
	}
	if len(rep.Verified) != 0 || rep.FpDecisions[0].Kept {
		t.Fatalf("singleton without LLM must be dropped: %+v", rep.FpDecisions)
	}
}

func TestRunMissingBinariesSkipAndFetchError(t *testing.T) {
	runner := &fakeRunner{}
	var calls []string
	fetch := func(ctx context.Context, url string, headers map[string]string, body []byte, timeout time.Duration) (int, []byte, error) {
		calls = append(calls, url)
		return 0, nil, errors.New("boom")
	}
	ws := t.TempDir()
	rep, err := Run(context.Background(), Config{
		WorkspaceDir: ws,
		Findings:     []FindingSpec{{Finding: FindingRef{ID: "A-1", PinnedBlockNumber: 5}, MatchTest: "test_x", ForkURL: "https://rpc.example", SignedTxs: []string{"0x1"}, SourceCount: 2}},
		Runner:       runner, Fetch: fetch,
	})
	if err != nil {
		t.Fatal(err)
	}
	g := rep.Readiness[0].Gates
	if g[G1] != StatusSkip || g[G2] != StatusSkip || g[G3] != StatusPass || g[G5] != StatusSkip {
		t.Fatalf("missing binaries should skip: %+v", g)
	}
	if g[G4] != StatusFail {
		t.Fatalf("relay error should fail G4: %+v", g)
	}
	if g[G6] != StatusSkip {
		t.Fatalf("no gas estimates -> skip G6: %+v", g)
	}
	// Only the relay (G4) and the txpool (G5) fetches happened.
	if len(calls) != 2 {
		t.Fatalf("fetch calls = %v", calls)
	}
	// Invalid finding id rejected.
	if _, err := Run(context.Background(), Config{WorkspaceDir: ws, Findings: []FindingSpec{{Finding: FindingRef{ID: "../x"}}}, Runner: runner, Fetch: fetch}); err == nil {
		t.Fatal("invalid finding id accepted")
	}
	if _, err := Run(context.Background(), Config{WorkspaceDir: ws, Runner: runner}); err == nil {
		t.Fatal("missing fetch accepted")
	}
}

func TestRunG3DriftMinorAndSkipNonG1(t *testing.T) {
	runner := &fakeRunner{fn: func(command string, args []string, env map[string]string) ToolResult {
		if command == "forge" {
			return ToolResult{Installed: true, ExitCode: 0, Stdout: "[PASS] test_drain() (gas: 100)"}
		}
		if command == "cast" {
			if containsArg(args, "--block") {
				return ToolResult{Installed: true, ExitCode: 0, Stdout: "0x01"}
			}
			return ToolResult{Installed: true, ExitCode: 0, Stdout: "0x09"}
		}
		return ToolResult{Installed: false}
	}}
	fetch := func(ctx context.Context, url string, headers map[string]string, body []byte, timeout time.Duration) (int, []byte, error) {
		return 200, []byte(`{"result":{"results":[]}}`), nil
	}
	ws := t.TempDir()
	rep, err := Run(context.Background(), Config{
		WorkspaceDir: ws,
		Findings: []FindingSpec{{Finding: FindingRef{ID: "X-1", PinnedBlockNumber: 5}, MatchTest: "test_x", ForkURL: "https://rpc.example",
			Slots: []SlotRef{{Contract: "0x1", Slot: "0x1", Label: "counter"}}, SourceCount: 2}},
		Runner: runner, Fetch: fetch,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Readiness[0].Gates[G3] != StatusDriftMinor {
		t.Fatalf("minor drift = %+v", rep.Readiness[0].Gates)
	}
	// skip_non_g1 only runs G1.
	callsBefore := len(runner.calls)
	rep, err = Run(context.Background(), Config{
		WorkspaceDir: ws, SkipNonG1: true,
		Findings: []FindingSpec{{Finding: FindingRef{ID: "X-2", PinnedBlockNumber: 5}, MatchTest: "test_x", ForkURL: "https://rpc.example", SourceCount: 2}},
		Runner:   runner, Fetch: fetch,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Readiness[0].Gates[G2] != StatusSkip || rep.Readiness[0].Score != 30 {
		t.Fatalf("skip_non_g1 readiness = %+v", rep.Readiness[0])
	}
	for _, c := range runner.calls[callsBefore:] {
		if strings.HasPrefix(c, "cast") {
			t.Fatalf("skip_non_g1 ran cast: %v", runner.calls[callsBefore:])
		}
	}
}

func TestGateWeightsAndArtefactJSON(t *testing.T) {
	runner := &fakeRunner{fn: func(command string, args []string, env map[string]string) ToolResult {
		return ToolResult{Installed: true, ExitCode: 0, Stdout: "ok"}
	}}
	ws := t.TempDir()
	rep, err := Run(context.Background(), Config{
		WorkspaceDir: ws, SkipNonG1: true,
		Findings:    []FindingSpec{{Finding: FindingRef{ID: "W-1", PinnedBlockNumber: 1}, MatchTest: "t", ForkURL: "u", SourceCount: 2}},
		GateWeights: map[GateID]int{G1: 7},
		Runner:      runner, Fetch: func(context.Context, string, map[string]string, []byte, time.Duration) (int, []byte, error) {
			return 200, nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Overrides merge over defaults: only G1 (weight 7) passes of 77 total -> 9.
	if rep.Readiness[0].Score != 9 {
		t.Fatalf("weights override score = %d", rep.Readiness[0].Score)
	}
	raw, err := readFile(ws + "/gates/W-1/G1.json")
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || obj["gate"] != "G1" || obj["status"] != "pass" {
		t.Fatalf("G1 artefact = %s err=%v", raw, err)
	}
}

func containsArg(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}
func boolPtr(b bool) *bool { return &b }
