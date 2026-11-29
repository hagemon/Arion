package remoteasr

import (
	"context"
	"sync"
	"time"

	"arion.local/core/domain/ports"
	"arion.local/desktop/infrastructure/asr"
)

// LocalBackend is the local recognition runtime used when remote ASR is disabled
// or unreachable. *modelruntime.Manager satisfies it directly.
type LocalBackend interface {
	ports.RecognizerFactory
	ports.Finalizer
	Ready() bool
	DecodeDraft(ctx context.Context, samples []float32, draft string, hotwords ...string) (string, error)
}

const probeTimeout = 1500 * time.Millisecond

// Router routes recognition sessions to the paired remote ASR server when
// enabled and reachable, falling back to the local model otherwise. If local
// has no model downloaded, the local backend returns MODEL_MISSING explicitly.
type Router struct {
	local LocalBackend

	mu         sync.RWMutex
	enabled    bool
	client     *Client
	lastRemote bool
}

// NewRouter wraps local with optional remote ASR routing.
func NewRouter(local LocalBackend) *Router {
	return &Router{local: local}
}

// Configure updates the active paired remote ASR client configuration.
func (r *Router) Configure(enabled bool, rawURL string, identity *Identity, serverPubKeyB64 string) error {
	if !enabled || rawURL == "" || identity == nil || serverPubKeyB64 == "" {
		r.mu.Lock()
		r.enabled = false
		r.client = nil
		r.mu.Unlock()
		return nil
	}
	client, err := NewClient(rawURL, identity, serverPubKeyB64)
	if err != nil {
		r.mu.Lock()
		r.enabled = false
		r.client = nil
		r.mu.Unlock()
		return err
	}
	r.mu.Lock()
	r.enabled = true
	r.client = client
	r.mu.Unlock()
	return nil
}

// RemoteConfigured reports whether the client is enabled and paired with a valid endpoint.
func (r *Router) RemoteConfigured() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.enabled && r.client != nil
}

// NewRecognizer satisfies ports.RecognizerFactory.
func (r *Router) NewRecognizer(ctx context.Context, req ports.RecognitionRequest) (ports.Recognizer, error) {
	r.mu.RLock()
	enabled, client := r.enabled, r.client
	r.mu.RUnlock()

	if enabled && client != nil {
		probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
		code, err := client.CheckHealth(probeCtx)
		cancel()
		if err == nil && code == HealthOK {
			r.mu.Lock()
			r.lastRemote = true
			r.mu.Unlock()
			dec := &fallbackDecoder{remote: client, local: r.local}
			streaming := asr.NewStreamingWithDecoder(dec, 16000, 0.8)
			return streaming.NewRecognizer(ctx, req)
		}
		// Remote is unreachable, revoked or its model is not ready: fall back to local.
	}
	r.mu.Lock()
	r.lastRemote = false
	r.mu.Unlock()
	return r.local.NewRecognizer(ctx, req)
}

// Finalize satisfies ports.Finalizer. Sessions that ran remotely already decoded
// their complete tail via the remote Qwen3-ASR worker, so no duplicate pass runs.
func (r *Router) Finalize(ctx context.Context, req ports.FinalizeRequest) (string, error) {
	r.mu.RLock()
	usedRemote := r.lastRemote
	r.mu.RUnlock()
	if usedRemote {
		return req.Draft, nil
	}
	return r.local.Finalize(ctx, req)
}

// fallbackDecoder falls back to the local model if a remote request fails mid-session
// and a local model is loaded. Otherwise it returns the remote error explicitly.
type fallbackDecoder struct {
	remote *Client
	local  LocalBackend
}

func (f *fallbackDecoder) DecodeDraft(ctx context.Context, samples []float32, draft string, hotwords ...string) (string, error) {
	text, err := f.remote.DecodeDraft(ctx, samples, draft, hotwords...)
	if err == nil || ctx.Err() != nil {
		return text, err
	}
	if f.local != nil && f.local.Ready() {
		return f.local.DecodeDraft(ctx, samples, draft, hotwords...)
	}
	return "", err
}
