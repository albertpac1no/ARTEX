package server

import (
	"context"
	"errors"
	"iter"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
)

// keyPoolProvider rotates across a profile's optional rotation keys when a
// key-level failure (429/quota/revoked key) hits, before letting the provider's
// error reach the profile-level failover pool. The pool of keys itself is
// process-wide (keyPools) so the cooldown/rotation history survives provider
// rebuilds. When the profile has only its primary key this wrapper is not used.
type keyPoolProvider struct {
	mu       sync.Mutex
	pool     *llmpool.KeyPool
	provs    map[int]llm.Provider
	factory  func(key string) (llm.Provider, error)
	baseIdx  int
	provName string
}

func newKeyPoolProvider(pool *llmpool.KeyPool, base llm.Provider, factory func(key string) (llm.Provider, error)) *keyPoolProvider {
	return &keyPoolProvider{pool: pool, provs: map[int]llm.Provider{pool.ActiveIndex(time.Now()): base}, factory: factory}
}

func (k *keyPoolProvider) providerAt(idx int) (llm.Provider, error) {
	k.mu.Lock()
	if p, ok := k.provs[idx]; ok {
		k.mu.Unlock()
		return p, nil
	}
	k.mu.Unlock()
	keys, _ := k.pool.Snapshot(time.Now())
	if idx < 0 || idx >= len(keys) {
		return nil, errors.New("key pool: invalid key index")
	}
	p, err := k.factory(keys[idx].APIKey)
	if err != nil {
		return nil, err
	}
	k.mu.Lock()
	if existing, ok := k.provs[idx]; ok {
		k.mu.Unlock()
		return existing, nil
	}
	k.provs[idx] = p
	k.mu.Unlock()
	return p, nil
}

// Stream implements llm.Provider: on a key-level error before anything has been
// emitted, bench the key and retry the request once on the next key.
func (k *keyPoolProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		idx := k.pool.ActiveIndex(time.Now())
		for attempt := 0; attempt < 2; attempt++ {
			prov, err := k.providerAt(idx)
			if err != nil {
				yield(llm.StreamEvent{}, err)
				return
			}
			emitted := false
			var held []llm.StreamEvent
			var keyErr error
			for ev, err := range prov.Stream(ctx, req) {
				if err != nil && !emitted && llmpool.IsKeyLevelFailure(err.Error()) {
					keyErr = err
					break
				}
				if err == nil && !emitted && ev.Type == llm.SEMessageStart {
					held = append(held, ev)
					continue
				}
				emitted = true
				for _, h := range held {
					if !yield(h, nil) {
						return
					}
				}
				held = nil
				if !yield(ev, err) {
					return
				}
				if err != nil {
					return
				}
			}
			if keyErr == nil {
				for _, h := range held {
					if !yield(h, nil) {
						return
					}
				}
				if !emitted {
					k.pool.ReportSuccess(idx)
				}
				return
			}
			next, rotated := k.pool.ReportFailure(idx, time.Now(), keyErr.Error())
			if !rotated || next == idx {
				yield(llm.StreamEvent{}, keyErr)
				return
			}
			idx = next
		}
		yield(llm.StreamEvent{}, errors.New("key pool: key-level failures exhausted the rotation budget"))
	}
}

// Complete implements llm.Provider with the same one-retry rotation.
func (k *keyPoolProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	idx := k.pool.ActiveIndex(time.Now())
	var total llm.Usage
	for attempt := 0; attempt < 2; attempt++ {
		prov, err := k.providerAt(idx)
		if err != nil {
			return llm.Message{}, "", total, err
		}
		msg, sr, usage, err := prov.Complete(ctx, req)
		total.Add(usage)
		if err == nil {
			k.pool.ReportSuccess(idx)
			return msg, sr, total, nil
		}
		if !llmpool.IsKeyLevelFailure(err.Error()) {
			return llm.Message{}, "", total, err
		}
		next, rotated := k.pool.ReportFailure(idx, time.Now(), err.Error())
		if !rotated || next == idx {
			return llm.Message{}, "", total, err
		}
		idx = next
	}
	return llm.Message{}, "", total, errors.New("key pool: key-level failures exhausted the rotation budget")
}

// keyPoolForProfile returns the process-wide key pool for a profile, building
// (or rebuilding) it when the configured key set changed. nil when the profile
// has no rotation keys beyond its primary key.
func (s *Server) keyPoolForProfile(id int64, primary string, extra []db.ProfileKey) *llmpool.KeyPool {
	keys := make([]llmpool.PoolKey, 0, len(extra)+1)
	if primary != "" {
		keys = append(keys, llmpool.PoolKey{Label: "primary", APIKey: primary})
	}
	for i, k := range extra {
		if k.APIKey == "" {
			continue
		}
		label := k.Label
		if label == "" {
			label = "key-" + string(rune('1'+i))
		}
		keys = append(keys, llmpool.PoolKey{Label: label, APIKey: k.APIKey})
	}
	if len(keys) <= 1 {
		return nil
	}
	s.keyPoolMu.Lock()
	defer s.keyPoolMu.Unlock()
	if s.keyPools == nil {
		s.keyPools = map[int64]*llmpool.KeyPool{}
	}
	if existing, ok := s.keyPools[id]; ok && sameKeySet(existing, keys) {
		return existing
	}
	pool := llmpool.NewKeyPool(keys)
	s.keyPools[id] = pool
	return pool
}

func sameKeySet(p *llmpool.KeyPool, keys []llmpool.PoolKey) bool {
	cur, _ := p.Snapshot(time.Now())
	if len(cur) != len(keys) {
		return false
	}
	for i := range cur {
		if cur[i].APIKey != keys[i].APIKey || cur[i].Label != keys[i].Label {
			return false
		}
	}
	return true
}

// wrapKeyPool wraps a profile's built provider with the rotation key pool when
// the profile has extra keys. The factory builds the same recorder-wrapped
// provider shape for an alternate key.
func (s *Server) wrapKeyPool(id int64, p *db.LLMProfile, cfg agent.Config, base llm.Provider) llm.Provider {
	if p == nil || len(p.APIKeys) == 0 {
		return base
	}
	pool := s.keyPoolForProfile(id, cfg.APIKey, p.APIKeys)
	if pool == nil {
		return base
	}
	factory := func(key string) (llm.Provider, error) {
		kcfg := cfg
		kcfg.APIKey = key
		kp, err := s.guardModelConfig(kcfg).NewProvider()
		if err != nil {
			return nil, err
		}
		kp = llmrec.Wrap(kp, s.m.PG(), kcfg.Model, p.Name, kcfg.ThinkingType, kcfg.ReasoningEffort, s.m.LLMRecordEnabled).WithFormat(kcfg.Format)
		return bindSideProvider(kp, kcfg, id, p.Name), nil
	}
	return newKeyPoolProvider(pool, base, factory)
}
