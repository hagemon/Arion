package remoteasr

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"arion.local/core/domain"
)

// Backend is the resident local recognition runtime shared with remote clients.
type Backend interface {
	Ready() bool
	DecodeDraft(ctx context.Context, samples []float32, draft string, hotwords ...string) (string, error)
}

// ServerFailure names a stable content-free server failure category.
type ServerFailure string

const (
	ServerFailNone      ServerFailure = ""
	ServerFailSecret    ServerFailure = "secret_missing"
	ServerFailPort      ServerFailure = "port_invalid"
	ServerFailPortInUse ServerFailure = "port_in_use"
	ServerFailListen    ServerFailure = "listen_failed"
)

// ServerStatus is the secret-free runtime projection of the embedded ASR server.
type ServerStatus struct {
	Running bool
	Port    int
	URL     string
	Failure ServerFailure
}

// ServiceURL returns the bind address URL shown in settings.
func ServiceURL(port int) string {
	return fmt.Sprintf("http://0.0.0.0:%d%s", port, TranscribePath)
}

// Server exposes a local Backend over encrypted HTTP endpoints.
type Server struct {
	backend Backend
	now     func() time.Time

	mu        sync.Mutex
	http      *http.Server
	listener  net.Listener
	key       [32]byte
	status    ServerStatus
	listeners []func(ServerStatus)

	replayMu  sync.Mutex
	seen      map[string]time.Time
	lastSweep time.Time
}

// NewServer creates a stopped remote ASR server backed by backend.
func NewServer(backend Backend) *Server {
	return &Server{backend: backend, now: time.Now, seen: map[string]time.Time{}}
}

// OnStatus registers a status observer called whenever server state changes.
func (s *Server) OnStatus(fn func(ServerStatus)) {
	s.mu.Lock()
	s.listeners = append(s.listeners, fn)
	status := s.status
	s.mu.Unlock()
	fn(status)
}

// Status returns the latest server state.
func (s *Server) Status() ServerStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

// Configure starts, updates or stops the embedded server.
func (s *Server) Configure(enabled bool, port int, secret string) error {
	s.stopLocked()
	if !enabled {
		s.publish(ServerStatus{Port: port, URL: ServiceURL(port)})
		return nil
	}
	if port < 1 || port > 65535 {
		s.publish(ServerStatus{Port: port, Failure: ServerFailPort})
		return errors.New("invalid server port")
	}
	secret = strings.TrimSpace(secret)
	if secret == "" {
		s.publish(ServerStatus{Port: port, URL: ServiceURL(port), Failure: ServerFailSecret})
		return errInvalidSecret
	}
	addr := fmt.Sprintf("0.0.0.0:%d", port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fail := ServerFailListen
		if strings.Contains(strings.ToLower(err.Error()), "address already in use") || strings.Contains(strings.ToLower(err.Error()), "bind") {
			fail = ServerFailPortInUse
		}
		s.publish(ServerStatus{Port: port, URL: ServiceURL(port), Failure: fail})
		return err
	}
	actualPort := port
	if tcp, ok := ln.Addr().(*net.TCPAddr); ok && tcp.Port > 0 {
		actualPort = tcp.Port
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+HealthPath, s.handleHealth)
	mux.HandleFunc("POST "+TranscribePath, s.handleTranscribe)
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	s.mu.Lock()
	s.key = deriveKey(secret)
	s.listener = ln
	s.http = srv
	s.mu.Unlock()
	s.resetReplay()
	s.publish(ServerStatus{Running: true, Port: actualPort, URL: ServiceURL(actualPort)})
	go func() {
		_ = srv.Serve(ln)
	}()
	return nil
}

// Close shuts down the server if running.
func (s *Server) Close() {
	s.stopLocked()
}

func (s *Server) stopLocked() {
	s.mu.Lock()
	srv := s.http
	ln := s.listener
	s.http = nil
	s.listener = nil
	s.mu.Unlock()
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	} else if ln != nil {
		_ = ln.Close()
	}
}

func (s *Server) publish(next ServerStatus) {
	s.mu.Lock()
	s.status = next
	listeners := append([]func(ServerStatus){}, s.listeners...)
	s.mu.Unlock()
	for _, fn := range listeners {
		fn(next)
	}
}

func (s *Server) currentKey() [32]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.key
}

const (
	// replayWindow covers both sides of maxClockSkew so a captured packet
	// cannot be replayed before its timestamp window expires.
	replayWindow    = 2 * maxClockSkew
	maxReplayCached = 8192
)

func (s *Server) resetReplay() {
	s.replayMu.Lock()
	s.seen = map[string]time.Time{}
	s.lastSweep = time.Time{}
	s.replayMu.Unlock()
}

// claimNonce records an authenticated request nonce and returns false if it was
// already seen within the replay window. Callers must only invoke this AFTER
// cryptographic authentication succeeds so unauthenticated traffic cannot fill it.
func (s *Server) claimNonce(nonce string) bool {
	now := s.now()
	cutoff := now.Add(-replayWindow)
	s.replayMu.Lock()
	defer s.replayMu.Unlock()
	if s.seen == nil {
		s.seen = map[string]time.Time{}
	}
	if len(s.seen) >= maxReplayCached || now.Sub(s.lastSweep) >= time.Minute {
		for k, seenAt := range s.seen {
			if !seenAt.After(cutoff) {
				delete(s.seen, k)
			}
		}
		s.lastSweep = now
	}
	if seenAt, exists := s.seen[nonce]; exists && seenAt.After(cutoff) {
		return false
	}
	s.seen[nonce] = now
	return true
}

func (s *Server) verifyTimestamp(raw string) error {
	ms, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return errUnauthorized
	}
	ts := time.UnixMilli(ms)
	now := s.now()
	if ts.Before(now.Add(-maxClockSkew)) || ts.After(now.Add(maxClockSkew)) {
		return errReplaySkew
	}
	return nil
}

// rejectStealth answers every unauthenticated, malformed, or replayed request
// with a plain 404 Not Found so scanners cannot fingerprint this ASR endpoint.
func rejectStealth(w http.ResponseWriter, r *http.Request) {
	http.NotFound(w, r)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ts := r.Header.Get(headerTimestamp)
	if err := s.verifyTimestamp(ts); err != nil {
		rejectStealth(w, r)
		return
	}
	nonceB64 := r.Header.Get(headerNonce)
	nonce, err := base64.RawURLEncoding.DecodeString(nonceB64)
	if err != nil || len(nonce) != nonceSize {
		rejectStealth(w, r)
		return
	}
	if !verifyHealthMAC(s.currentKey(), ts, nonceB64, r.Header.Get(headerAuth)) {
		rejectStealth(w, r)
		return
	}
	if !s.claimNonce("h:" + nonceB64) {
		rejectStealth(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		OK         bool `json:"ok"`
		ModelReady bool `json:"model_ready"`
	}{OK: true, ModelReady: s.backend != nil && s.backend.Ready()})
}

func (s *Server) handleTranscribe(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get(headerVersion) != "1" {
		rejectStealth(w, r)
		return
	}
	ts := r.Header.Get(headerTimestamp)
	if err := s.verifyTimestamp(ts); err != nil {
		rejectStealth(w, r)
		return
	}
	nonceB64 := r.Header.Get(headerNonce)
	nonce, err := base64.RawURLEncoding.DecodeString(nonceB64)
	if err != nil || len(nonce) != nonceSize {
		rejectStealth(w, r)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil || len(body) > maxBodyBytes {
		rejectStealth(w, r)
		return
	}
	key := s.currentKey()
	plain, err := open(key, nonce, body, requestAAD(ts, r.Method, r.URL.Path))
	if err != nil {
		rejectStealth(w, r)
		return
	}
	if !s.claimNonce("t:" + nonceB64) {
		rejectStealth(w, r)
		return
	}
	req, err := decodePayload(plain)
	if err != nil {
		http.Error(w, "bad payload", http.StatusBadRequest)
		return
	}
	if s.backend == nil || !s.backend.Ready() {
		http.Error(w, string(domain.CodeModelMissing), http.StatusServiceUnavailable)
		return
	}
	text, err := s.backend.DecodeDraft(r.Context(), req.Samples, req.Draft, req.Hotwords...)
	if err != nil {
		if r.Context().Err() != nil {
			return
		}
		if domain.CodeOf(err) == domain.CodeModelMissing {
			http.Error(w, string(domain.CodeModelMissing), http.StatusServiceUnavailable)
			return
		}
		http.Error(w, "inference failed", http.StatusInternalServerError)
		return
	}
	respNonce, sealed, err := seal(key, []byte(text), responseAAD(nonceB64))
	if err != nil {
		http.Error(w, "seal failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set(headerVersion, "1")
	w.Header().Set(headerNonce, base64.RawURLEncoding.EncodeToString(respNonce))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(sealed)
}
