package cryptogate

import (
	"context"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEvaluateArmAuthorization(t *testing.T) {
	cwd := t.TempDir()
	authFile := filepath.Join(cwd, "authorization.md")
	_ = os.WriteFile(authFile, []byte("signed"), 0o600)
	ready := ArmReadiness{Score: 95}
	base := ArmConfig{AllowOnChainBroadcast: true, CustomerAuthorizationSigned: true, AuthorizationPath: "authorization.md", MaxTxValueUSD: 100}

	if d := EvaluateArmAuthorization(ArmConfig{}, ready, cwd); d.Authorized || d.Reason != "broadcast_not_allowed" || d.Mode != "shadow" {
		t.Fatalf("default must stay shadow: %+v", d)
	}
	if d := EvaluateArmAuthorization(ArmConfig{AllowOnChainBroadcast: true}, ready, cwd); d.Authorized || d.Reason != "not_signed" {
		t.Fatalf("unsigned: %+v", d)
	}
	a := base
	a.AuthorizationPath = ""
	if d := EvaluateArmAuthorization(a, ready, cwd); d.Reason != "authorization_file_missing" {
		t.Fatalf("empty path: %+v", d)
	}
	a = base
	a.AuthorizationPath = "missing.md"
	if d := EvaluateArmAuthorization(a, ready, cwd); d.Reason != "authorization_file_missing" {
		t.Fatalf("missing file: %+v", d)
	}
	if d := EvaluateArmAuthorization(base, ArmReadiness{Score: 89}, cwd); d.Authorized || d.Reason != "readiness_too_low" || !strings.Contains(d.Detail, "89 < required 90") {
		t.Fatalf("low score: %+v", d)
	}
	if d := EvaluateArmAuthorization(base, ready, cwd); !d.Authorized || d.Mode != "mainnet" {
		t.Fatalf("authorized: %+v", d)
	}
	// MinReadinessScore override.
	low := base
	low.MinReadinessScore = 50
	if d := EvaluateArmAuthorization(low, ArmReadiness{Score: 60}, cwd); !d.Authorized {
		t.Fatalf("min score override: %+v", d)
	}
	// Absolute path also works; directories do not.
	abs := base
	abs.AuthorizationPath = authFile
	if d := EvaluateArmAuthorization(abs, ready, "/nonexistent"); !d.Authorized {
		t.Fatalf("absolute auth path: %+v", d)
	}
	dir := base
	dir.AuthorizationPath = cwd
	if d := EvaluateArmAuthorization(dir, ready, cwd); d.Reason != "authorization_file_missing" {
		t.Fatalf("dir as auth file: %+v", d)
	}
}

func TestCheckTxValueCap(t *testing.T) {
	if d := CheckTxValueCap(ArmConfig{}, 10); d.Authorized || d.Reason != "tx_value_exceeds_cap" {
		t.Fatalf("unset cap: %+v", d)
	}
	if d := CheckTxValueCap(ArmConfig{MaxTxValueUSD: 50}, 51); d.Authorized || !strings.Contains(d.Detail, "exceeds") {
		t.Fatalf("over cap: %+v", d)
	}
	if d := CheckTxValueCap(ArmConfig{MaxTxValueUSD: 50}, 50); !d.Authorized {
		t.Fatalf("at cap: %+v", d)
	}
}

type fakeSigner struct {
	gotValue string
	resp     string
}

func (f *fakeSigner) dial(ctx context.Context, sock string) (net.Conn, error) {
	c1, c2 := net.Pipe()
	go func() {
		defer c2.Close()
		buf := make([]byte, 4096)
		n, _ := c2.Read(buf)
		var req struct {
			Method string `json:"method"`
			Params struct {
				ValueWei string `json:"valueWei"`
			} `json:"params"`
		}
		_ = json.Unmarshal(buf[:n], &req)
		f.gotValue = req.Params.ValueWei
		_, _ = c2.Write([]byte(f.resp))
	}()
	return c1, nil
}

func TestSignerClientCapAndProtocol(t *testing.T) {
	fs := &fakeSigner{resp: `{"signedTx":"0xsigned"}`}
	c := NewSignerClient(SignerClientOptions{SocketPath: "/tmp/x.sock", MaxValuePerTxWei: big.NewInt(1000), Dial: fs.dial, Timeout: time.Second})
	if _, err := c.Sign(context.Background(), map[string]any{"to": "0x1"}, "1001"); err == nil {
		t.Fatal("cap not enforced")
	} else {
		var capErr *SignerCapError
		if !errors.As(err, &capErr) || capErr.ValueWei.Int64() != 1001 {
			t.Fatalf("wrong error: %v", err)
		}
		if fs.gotValue != "" {
			t.Fatalf("signer was contacted despite cap violation: %q", fs.gotValue)
		}
	}
	resp, err := c.Sign(context.Background(), map[string]any{"to": "0x1"}, "1000")
	if err != nil || resp.SignedTx != "0xsigned" || fs.gotValue != "1000" {
		t.Fatalf("sign: resp=%+v err=%v got=%q", resp, err, fs.gotValue)
	}
	fs.resp = `{"error":"boom"}`
	if _, err := c.Sign(context.Background(), nil, "0"); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("signer error not surfaced: %v", err)
	}
	fs.resp = `{"nope":1}`
	if _, err := c.Sign(context.Background(), nil, "0"); err == nil || !strings.Contains(err.Error(), "signedTx") {
		t.Fatalf("missing signedTx not detected: %v", err)
	}
	fs.resp = `not-json`
	if _, err := c.Sign(context.Background(), nil, "0"); err == nil || !strings.Contains(err.Error(), "parse") {
		t.Fatalf("parse error not surfaced: %v", err)
	}
}

func TestRunShadowArm(t *testing.T) {
	ws := t.TempDir()
	var methods []string
	var signedCount int
	out, err := RunShadowArm(context.Background(), ShadowArmInput{
		WorkspaceDir: ws, FindingID: "C-01", ForkURL: "https://rpc.example",
		TxEnvelopes: []TxEnvelope{{To: "0x1", Data: "0x", Value: "0"}},
		Sign: func(ctx context.Context, rpcURL string, env TxEnvelope) (string, string, error) {
			signedCount++
			if rpcURL != "http://127.0.0.1:9999" {
				return "", "", errors.New("must sign against fork")
			}
			return "0xraw", "0xSender", nil
		},
		StartFork: func(ctx context.Context, forkURL string) (string, func(), error) {
			return "http://127.0.0.1:9999", func() {}, nil
		},
		RPC: func(ctx context.Context, rpcURL, method string, params ...any) (json.RawMessage, error) {
			methods = append(methods, method)
			switch method {
			case "eth_sendRawTransaction":
				return json.RawMessage(`"0xhash"`), nil
			default:
				return json.RawMessage(`{"ok":true}`), nil
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if signedCount != 1 || len(out.SignedTxs) != 1 {
		t.Fatalf("signed=%d out=%+v", signedCount, out)
	}
	want := []string{"anvil_setBalance", "eth_sendRawTransaction", "debug_traceTransaction", "debug_traceTransaction"}
	if strings.Join(methods, ",") != strings.Join(want, ",") {
		t.Fatalf("rpc methods = %v", methods)
	}
	for _, p := range []string{out.TracePath, out.StateDiffPath, out.CalldataPath} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("missing %s: %v", p, err)
		}
	}
	if strings.Join(methods, ",") == "" || methods[0] != "anvil_setBalance" {
		t.Fatal("sender not funded")
	}
	// Finding id escaping the workspace is rejected.
	if _, err := RunShadowArm(context.Background(), ShadowArmInput{
		WorkspaceDir: ws, FindingID: "../../escape", ForkURL: "u",
		Sign:      func(context.Context, string, TxEnvelope) (string, string, error) { return "0x", "0x", nil },
		StartFork: func(context.Context, string) (string, func(), error) { return "r", func() {}, nil },
		RPC:       func(context.Context, string, string, ...any) (json.RawMessage, error) { return nil, nil },
	}); err == nil {
		t.Fatal("escaping finding id accepted")
	}
	if _, err := RunShadowArm(context.Background(), ShadowArmInput{WorkspaceDir: ws, FindingID: "C-01"}); err == nil {
		t.Fatal("missing hooks accepted")
	}
}
