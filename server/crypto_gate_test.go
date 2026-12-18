package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/cryptogate"
	"github.com/Autumn-27/artex/db"
)

type gateFakeRunner struct{ calls []string }

func (f *gateFakeRunner) Run(ctx context.Context, command string, args []string, cwd string, env map[string]string, timeout time.Duration) cryptogate.ToolResult {
	f.calls = append(f.calls, command+" "+strings.Join(args, " "))
	switch command {
	case "forge":
		return cryptogate.ToolResult{Installed: true, ExitCode: 0, Stdout: "[PASS] test_drain() (gas: 120000)"}
	case "cast":
		return cryptogate.ToolResult{Installed: true, ExitCode: 0, Stdout: "0x01"}
	}
	return cryptogate.ToolResult{Installed: false}
}

func TestCryptoGateCheckTool(t *testing.T) {
	s, token := newCFTestServer(t)
	m := s.m
	task, err := m.CreateTask("crypto gate", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()
	nodeID, _ := task.Store.AddNode(db.KindFinding, map[string]any{"summary": "drain"}, 5, "confirmed", "worker", nil)
	findingID, err := m.pg.AddFinding(taskID, nodeID, "reentrancy", "Reentrancy drain", db.SeverityCritical, "drain", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteFinding(findingID)

	runner := &gateFakeRunner{}
	s.gateRunner = runner
	s.gateFetch = func(ctx context.Context, url string, headers map[string]string, body []byte, timeout time.Duration) (int, []byte, error) {
		if strings.Contains(string(body), "eth_callBundle") {
			return 200, []byte(`{"result":{"results":[{"gasUsed":50000}]}}`), nil
		}
		return 200, []byte(`{"result":{"pending":{"0x1":{"0x1":{"raw":"0xdeadbeefdead"}}}}}`), nil
	}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
	tool := s.toolCryptoGateCheck()
	call := func(body string) (bool, string) {
		res, err := tool.Call(ctx, json.RawMessage(body), nil)
		if err != nil {
			return true, err.Error()
		}
		return res.IsError, res.Flatten()
	}
	fid := strconv.FormatInt(findingID, 10)
	okBody := `{"finding_id":` + fid + `,"findings":[{"finding_ref":"C-01","title":"Drain","pinned_block":100,"match_test":"test_drain","fork_url":"https://rpc.example","slots":[{"contract":"0xabc","slot":"0x0","label":"totalSupply"}],"signed_txs":["0xdead"],"source_count":2}]}`
	isErr, text := call(okBody)
	if isErr {
		t.Fatalf("crypto_gate_check failed: %s", text)
	}
	var out struct {
		Readiness        []cryptogate.ArmReadiness               `json:"readiness"`
		Verified         []cryptogate.ArmReadiness               `json:"verified_findings"`
		GateStatuses     map[string]map[cryptogate.GateID]string `json:"gates"`
		ArmAuthorization map[string]cryptogate.ArmAuthDecision   `json:"arm_authorization"`
		Artifact         struct {
			ID       int64  `json:"id"`
			Kind     string `json:"kind"`
			Filename string `json:"filename"`
		} `json:"artifact"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("output not JSON: %v %s", err, text)
	}
	if len(out.Readiness) != 1 || out.Readiness[0].Score != 100 || len(out.Verified) != 1 {
		t.Fatalf("readiness=%+v verified=%d", out.Readiness, len(out.Verified))
	}
	if out.Artifact.ID == 0 || out.Artifact.Kind != "gate_report" || out.Artifact.Filename != "gate_report.json" {
		t.Fatalf("artifact = %+v", out.Artifact)
	}
	// Shadow-only by default: broadcast not allowed.
	if d := out.ArmAuthorization["C-01"]; d.Authorized || d.Mode != "shadow" || d.Reason != "broadcast_not_allowed" {
		t.Fatalf("arm authorization default = %+v", d)
	}
	// Artifact is listed through the artifacts API.
	req := httptest.NewRequest(http.MethodGet, "/api/findings/"+fid+"/artifacts", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"kind":"gate_report"`) {
		t.Fatalf("artifact list status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Invalid inputs.
	if isErr, text := call(`{"findings":[]}`); !isErr {
		t.Fatalf("empty findings accepted: %s", text)
	}
	if isErr, text := call(`{"findings":[{"finding_ref":"C-02","fork_url":"ftp://x","match_test":"t"}]}`); !isErr || !strings.Contains(text, "http(s)") {
		t.Fatalf("bad fork_url: isErr=%v %s", isErr, text)
	}
	if isErr, text := call(`{"findings":[{"finding_ref":"C-03","fork_url":"https://rpc.example","match_test":"t","project_dir":"../outside"}]}`); !isErr {
		t.Fatalf("escaping project_dir accepted: %s", text)
	}
	// Without task context fails.
	res, err := tool.Call(context.Background(), json.RawMessage(`{"findings":[{"finding_ref":"C-04","fork_url":"https://rpc.example","match_test":"t"}]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "task run context") {
		t.Fatalf("missing task context: isErr=%v %s", res.IsError, res.Flatten())
	}
	// Unknown finding id fails.
	if isErr, text := call(`{"finding_id":999999,"findings":[{"finding_ref":"C-05","fork_url":"https://rpc.example","match_test":"t"}]}`); !isErr {
		t.Fatalf("unknown finding accepted: %s", text)
	}
	// skip_non_g1: only G1 runs (one forge call).
	before := len(runner.calls)
	if isErr, text := call(`{"skip_non_g1":true,"findings":[{"finding_ref":"C-06","fork_url":"https://rpc.example","match_test":"t","source_count":2}]}`); isErr {
		t.Fatalf("skip_non_g1 failed: %s", text)
	}
	if len(runner.calls)-before != 1 || !strings.HasPrefix(runner.calls[before], "forge ") {
		t.Fatalf("skip_non_g1 calls = %v", runner.calls[before:])
	}
	// Allow broadcast without signed authorization -> still not signed.
	policy, _ := task.Store.GetActionPolicy()
	policy.AllowOnChainBroadcast = true
	if err := task.Store.SetActionPolicy(policy, "test"); err != nil {
		t.Fatal(err)
	}
	_, text = call(`{"skip_non_g1":true,"findings":[{"finding_ref":"C-07","fork_url":"https://rpc.example","match_test":"t","source_count":2}]}`)
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	if d := out.ArmAuthorization["C-07"]; d.Authorized || d.Reason != "not_signed" {
		t.Fatalf("broadcast allowed without signed authorization: %+v", d)
	}
}
