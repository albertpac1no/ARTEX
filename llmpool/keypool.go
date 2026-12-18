// Copyright (C) 2025 Keygraph, Inc. (Cerberos ai/key-pool.ts) — AGPL-3.0-or-later.
// Ported to Go for ARTEX: per-profile API key rotation with a storm guard.
package llmpool

import (
	"strings"
	"sync"
	"time"
)

const (
	// KeyCooldown is how long a key that failed at the key level (429/quota/
	// revoked) is benched before it is tried again.
	KeyCooldown = 5 * time.Minute
	// MaxRotationsPerHour caps key rotations per profile. A burst of rotations
	// means the whole account/quota is unhealthy; let the profile-level breaker
	// take over instead of cycling keys forever.
	MaxRotationsPerHour = 6
)

// PoolKey is one rotation key and its health state.
type PoolKey struct {
	Label        string    `json:"label,omitempty"`
	APIKey       string    `json:"api_key,omitempty"`
	BenchedUntil time.Time `json:"benched_until,omitempty"`
	LastError    string    `json:"last_error,omitempty"`
	Failures     int       `json:"failures,omitempty"`
}

// KeyPool is the per-profile key rotation state. Safe for concurrent use.
type KeyPool struct {
	mu        sync.Mutex
	keys      []PoolKey
	rotations []time.Time
	active    int
}

// NewKeyPool builds a pool over keys (the profile's primary key first, then
// the extra rotation keys). Returns nil when keys is empty.
func NewKeyPool(keys []PoolKey) *KeyPool {
	if len(keys) == 0 {
		return nil
	}
	cp := make([]PoolKey, len(keys))
	copy(cp, keys)
	return &KeyPool{keys: cp}
}

// Len reports the number of keys in the pool.
func (p *KeyPool) Len() int {
	if p == nil {
		return 0
	}
	return len(p.keys)
}

// Snapshot returns a copy of the keys and rotation history for status output.
func (p *KeyPool) Snapshot(now time.Time) ([]PoolKey, int) {
	if p == nil {
		return nil, 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]PoolKey, len(p.keys))
	copy(out, p.keys)
	return out, p.rotationsLastHour(now)
}

// Key returns the active key (for tests/inspection).
func (p *KeyPool) Key() PoolKey {
	if p == nil {
		return PoolKey{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.keys[p.active]
}

func (p *KeyPool) rotationsLastHour(now time.Time) int {
	cutoff := now.Add(-time.Hour)
	n := 0
	for _, t := range p.rotations {
		if t.After(cutoff) {
			n++
		}
	}
	return n
}

// ActiveIndex returns the index of the key to use at now: the current active
// key if not benched, else the first unbenched key, else the active one (last
// resort, matching the LLM pool's "probe the head rather than stall" rule).
func (p *KeyPool) ActiveIndex(now time.Time) int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.activeIndexLocked(now)
}

func (p *KeyPool) activeIndexLocked(now time.Time) int {
	if !now.Before(p.keys[p.active].BenchedUntil) {
		return p.active
	}
	for i, k := range p.keys {
		if !now.Before(k.BenchedUntil) {
			return i
		}
	}
	return p.active
}

// ReportFailure marks the key at idx as failed at the key level at now (bencher
// for KeyCooldown). It returns the next key index to try and whether a rotation
// happened. When the storm guard (MaxRotationsPerHour) is hit the rotation is
// refused (rotated=false) and the caller should let the profile-level failover
// handle it.
func (p *KeyPool) ReportFailure(idx int, now time.Time, errMsg string) (next int, rotated bool) {
	if p == nil || idx < 0 || idx >= len(p.keys) {
		return 0, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keys[idx].BenchedUntil = now.Add(KeyCooldown)
	p.keys[idx].LastError = errMsg
	p.keys[idx].Failures++
	// prune old rotations
	cutoff := now.Add(-time.Hour)
	kept := p.rotations[:0]
	for _, t := range p.rotations {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	p.rotations = kept
	if len(p.rotations) >= MaxRotationsPerHour || len(p.keys) == 1 {
		return p.active, false
	}
	// next unbenched key, starting after idx
	for step := 1; step <= len(p.keys); step++ {
		cand := (idx + step) % len(p.keys)
		if !now.Before(p.keys[cand].BenchedUntil) {
			p.active = cand
			p.rotations = append(p.rotations, now)
			return cand, true
		}
	}
	return p.active, false
}

// ReportSuccess clears the failure state of the key at idx.
func (p *KeyPool) ReportSuccess(idx int) {
	if p == nil || idx < 0 || idx >= len(p.keys) {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keys[idx].BenchedUntil = time.Time{}
	p.keys[idx].LastError = ""
	p.active = idx
}

// IsKeyLevelFailure reports whether an error message indicates a key/account
// level problem (rate limit, quota, revoked key) that another key of the same
// profile might fix. Ported from Cerberos IsKeyLevelFailure.
func IsKeyLevelFailure(msg string) bool {
	m := strings.ToLower(msg)
	if m == "" {
		return false
	}
	needles := []string{
		"429", "too many requests", "rate limit", "rate_limit", "ratelimit",
		"402", "payment required", "insufficient", "quota", "credit balance",
		"spending limit", "spending cap", "budget exceeded", "exceeded your current quota",
		"401", "403", "invalid api key", "incorrect api key", "api key not valid",
		"unauthorized", "authentication_error", "permission_error", "invalid_api_key",
		"key has been revoked", "revoked", "billing",
	}
	for _, n := range needles {
		if strings.Contains(m, n) {
			return true
		}
	}
	return false
}
