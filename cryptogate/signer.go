// Mainnet-arm signer client (port of Cerberos chimera/arm/signer-client.ts).
//
// Copyright (C) 2025 Keygraph, Inc. — AGPL-3.0-or-later.
//
// Talks to the chimera-signer sidecar over a UNIX domain socket (or any
// injectable conn). The worker never touches the raw key; the signer holds it
// on tmpfs and returns only the signed raw transaction. The per-tx value cap
// is enforced client-side BEFORE the request leaves the worker, and the
// sidecar enforces it again as defense-in-depth.
package cryptogate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"time"
)

type SignerCapError struct {
	ValueWei *big.Int
	CapWei   *big.Int
}

func (e *SignerCapError) Error() string {
	return fmt.Sprintf("Tx value %s wei exceeds operator cap %s wei", e.ValueWei.String(), e.CapWei.String())
}

type SignerProtocolError struct {
	Msg string
}

func (e *SignerProtocolError) Error() string { return e.Msg }

type SignerClientOptions struct {
	SocketPath       string
	MaxValuePerTxWei *big.Int
	Timeout          time.Duration
	// Dial is a test hook; defaults to net.Dial("unix", socketPath).
	Dial func(ctx context.Context, socketPath string) (net.Conn, error)
}

type SignTxRequest struct {
	TxJSON   map[string]any `json:"txJson"`
	ValueWei string         `json:"valueWei"`
}

type SignTxResponse struct {
	SignedTx string `json:"signedTx"`
}

type SignerClient struct {
	opts SignerClientOptions
}

func NewSignerClient(opts SignerClientOptions) *SignerClient {
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.MaxValuePerTxWei == nil {
		opts.MaxValuePerTxWei = big.NewInt(0)
	}
	return &SignerClient{opts: opts}
}

// Sign validates the value cap, sends sign_tx to the signer and returns the
// signed raw transaction.
func (c *SignerClient) Sign(ctx context.Context, txJSON map[string]any, valueWei string) (*SignTxResponse, error) {
	value, ok := new(big.Int).SetString(valueWei, 10)
	if !ok {
		return nil, &SignerProtocolError{Msg: fmt.Sprintf("invalid valueWei %q", valueWei)}
	}
	if value.Cmp(c.opts.MaxValuePerTxWei) > 0 {
		return nil, &SignerCapError{ValueWei: value, CapWei: c.opts.MaxValuePerTxWei}
	}
	dial := c.opts.Dial
	if dial == nil {
		dial = func(ctx context.Context, p string) (net.Conn, error) {
			d := net.Dialer{}
			return d.DialContext(ctx, "unix", p)
		}
	}
	cctx, cancel := context.WithTimeout(ctx, c.opts.Timeout)
	defer cancel()
	conn, err := dial(cctx, c.opts.SocketPath)
	if err != nil {
		return nil, &SignerProtocolError{Msg: err.Error()}
	}
	defer conn.Close()
	if deadline, ok := cctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	payload, _ := json.Marshal(map[string]any{"method": "sign_tx", "params": SignTxRequest{TxJSON: txJSON, ValueWei: valueWei}})
	if _, err := conn.Write(payload); err != nil {
		return nil, &SignerProtocolError{Msg: err.Error()}
	}
	if uc, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = uc.CloseWrite()
	}
	raw, err := io.ReadAll(io.LimitReader(conn, 1<<20))
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, &SignerProtocolError{Msg: err.Error()}
	}
	var resp struct {
		SignedTx string `json:"signedTx"`
		Error    string `json:"error"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, &SignerProtocolError{Msg: "signer response parse error: " + err.Error()}
	}
	if resp.Error != "" {
		return nil, &SignerProtocolError{Msg: resp.Error}
	}
	if resp.SignedTx == "" {
		return nil, &SignerProtocolError{Msg: "signer did not return a signedTx"}
	}
	return &SignTxResponse{SignedTx: resp.SignedTx}, nil
}
