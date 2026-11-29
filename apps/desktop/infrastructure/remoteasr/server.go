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
	ServerFailIdentity  ServerFailure = "identity_missing"
	ServerFailPort      ServerFailure = "port_invalid"
	ServerFailPortInUse ServerFailure = "port_in_use"
	ServerFailListen    ServerFailure = "listen_failed"
)

// ServerStatus is the secret-free runtime projection of the embedded ASR server.
type ServerStatus struct {
	Running               bool
	Port                  int
	HostFingerprint       string
	ActiveTicketCode      string
	ActiveTicketExpiresAt time.Time
	Devices               []PairedDevice
	Failure               ServerFailure
}

type pendingTicket struct {
	code      string
	token     []byte
	expiresAt time.Time
	timer     *time.Timer
}

// Server exposes a local Backend over mutually authenticated, encrypted HTTP endpoints
// using one-time pairing tickets and a per-device public key allowlist.
type Server struct {
	backend    Backend
	devices    DeviceStore
	serverName string
	now        func() time.Time

	mu        sync.Mutex
	http      *http.Server
	listener  net.Listener
	identity  *Identity
	ticket    *pendingTicket
	status    ServerStatus
	listeners []func(ServerStatus)

	replayMu  sync.Mutex
	seen      map[string]time.Time
	lastSweep time.Time
}

// NewServer creates a stopped remote ASR server backed by backend and devices.
// If devices is nil, an in-memory allowlist is used.
func NewServer(backend Backend, devices DeviceStore) *Server {
	if devices == nil {
		devices, _ = OpenFileDeviceStore("")
	}
	return &Server{
		backend:    backend,
		devices:    devices,
		serverName: DefaultDeviceName(),
		now:        time.Now,
		seen:       map[string]time.Time{},
		status:     ServerStatus{Devices: devices.List()},
	}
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
func (s *Server) Configure(enabled bool, port int, identity *Identity) error {
	s.stopLocked()
	s.clearTicketLocked(false)
	fp := ""
	if identity != nil {
		fp = identity.Fingerprint()
	}
	if !enabled {
		s.mu.Lock()
		s.identity = identity
		s.mu.Unlock()
		s.publish(ServerStatus{
			Port:            port,
			HostFingerprint: fp,
			Devices:         s.devices.List(),
		})
		return nil
	}
	if port < 1 || port > 65535 {
		s.publish(ServerStatus{
			Port:            port,
			HostFingerprint: fp,
			Devices:         s.devices.List(),
			Failure:         ServerFailPort,
		})
		return errors.New("invalid server port")
	}
	if identity == nil || identity.priv == nil {
		s.publish(ServerStatus{
			Port:    port,
			Devices: s.devices.List(),
			Failure: ServerFailIdentity,
		})
		return errInvalidIdentity
	}
	addr := fmt.Sprintf("0.0.0.0:%d", port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fail := ServerFailListen
		if strings.Contains(strings.ToLower(err.Error()), "address already in use") || strings.Contains(strings.ToLower(err.Error()), "bind") {
			fail = ServerFailPortInUse
		}
		s.publish(ServerStatus{
			Port:            port,
			HostFingerprint: fp,
			Devices:         s.devices.List(),
			Failure:         fail,
		})
		return err
	}
	actualPort := port
	if tcp, ok := ln.Addr().(*net.TCPAddr); ok && tcp.Port > 0 {
		actualPort = tcp.Port
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+PairRedeemPath, s.handlePairRedeem)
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
	s.identity = identity
	s.listener = ln
	s.http = srv
	s.mu.Unlock()
	s.resetReplay()
	s.publish(ServerStatus{
		Running:         true,
		Port:            actualPort,
		HostFingerprint: fp,
		Devices:         s.devices.List(),
	})
	go func() {
		_ = srv.Serve(ln)
	}()
	return nil
}

// CreatePairingTicket issues a single-use enrollment ticket valid for ttl.
// Any previously active unused ticket is replaced.
func (s *Server) CreatePairingTicket(ttl time.Duration) (PairingTicket, error) {
	if ttl <= 0 {
		ttl = DefaultPairingTicketTTL
	}
	s.mu.Lock()
	if s.http == nil || s.identity == nil {
		s.mu.Unlock()
		return PairingTicket{}, errors.New("remote ASR server is not running")
	}
	pub := s.identity.PublicKey()
	s.mu.Unlock()

	token, err := randomBytes(ticketTokenSize)
	if err != nil {
		return PairingTicket{}, err
	}
	code, err := EncodePairingTicket(pub, token)
	if err != nil {
		return PairingTicket{}, err
	}
	expiresAt := s.now().Add(ttl)

	s.mu.Lock()
	if s.ticket != nil && s.ticket.timer != nil {
		s.ticket.timer.Stop()
	}
	pt := &pendingTicket{
		code:      code,
		token:     token,
		expiresAt: expiresAt,
	}
	pt.timer = time.AfterFunc(ttl, func() {
		s.expireTicket(pt)
	})
	s.ticket = pt
	next := s.snapshotStatusLocked()
	s.mu.Unlock()
	s.publish(next)
	return PairingTicket{Code: code, ExpiresAt: expiresAt}, nil
}

// CancelPairingTicket invalidates the current active pairing ticket, if any.
func (s *Server) CancelPairingTicket() {
	s.clearTicketLocked(true)
}

// RevokeDevice removes a paired device from the allowlist immediately.
func (s *Server) RevokeDevice(id string) error {
	removed, err := s.devices.Remove(id)
	if err != nil {
		return err
	}
	if !removed {
		return nil
	}
	s.mu.Lock()
	next := s.snapshotStatusLocked()
	s.mu.Unlock()
	s.publish(next)
	return nil
}

// Close shuts down the server if running.
func (s *Server) Close() {
	s.clearTicketLocked(false)
	s.stopLocked()
}

func (s *Server) expireTicket(pt *pendingTicket) {
	s.mu.Lock()
	if s.ticket != pt {
		s.mu.Unlock()
		return
	}
	s.ticket = nil
	next := s.snapshotStatusLocked()
	s.mu.Unlock()
	s.publish(next)
}

func (s *Server) clearTicketLocked(notify bool) {
	s.mu.Lock()
	if s.ticket != nil && s.ticket.timer != nil {
		s.ticket.timer.Stop()
	}
	had := s.ticket != nil
	s.ticket = nil
	var next ServerStatus
	if notify && had {
		next = s.snapshotStatusLocked()
	}
	s.mu.Unlock()
	if notify && had {
		s.publish(next)
	}
}

func (s *Server) snapshotStatusLocked() ServerStatus {
	st := s.status
	st.Devices = s.devices.List()
	if s.identity != nil {
		st.HostFingerprint = s.identity.Fingerprint()
	}
	if s.ticket != nil && s.now().Before(s.ticket.expiresAt) {
		st.ActiveTicketCode = s.ticket.code
		st.ActiveTicketExpiresAt = s.ticket.expiresAt
	} else {
		st.ActiveTicketCode = ""
		st.ActiveTicketExpiresAt = time.Time{}
	}
	return st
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

func (s *Server) currentIdentity() *Identity {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.identity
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

// rejectStealth answers every unauthenticated, malformed, expired, revoked, or
// replayed request with a plain 404 Not Found so scanners cannot fingerprint
// this ASR endpoint.
func rejectStealth(w http.ResponseWriter, r *http.Request) {
	http.NotFound(w, r)
}

type pairRedeemRequest struct {
	DeviceName string `json:"device_name"`
	ClientPub  string `json:"client_pub"`
}

type pairRedeemResponse struct {
	OK         bool   `json:"ok"`
	ServerName string `json:"server_name"`
	DeviceID   string `json:"device_id"`
}

type healthResponse struct {
	OK         bool   `json:"ok"`
	ModelReady bool   `json:"model_ready"`
	ServerName string `json:"server_name"`
}

func (s *Server) handlePairRedeem(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get(headerVersion) != wireVersion {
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
	ephPubB64 := r.Header.Get(headerEphemeral)
	ephPub, err := ParsePublicKey(ephPubB64)
	if err != nil {
		rejectStealth(w, r)
		return
	}

	s.mu.Lock()
	id := s.identity
	pt := s.ticket
	var token []byte
	if pt != nil && s.now().Before(pt.expiresAt) {
		token = append([]byte(nil), pt.token...)
	} else {
		pt = nil
	}
	s.mu.Unlock()
	if id == nil || pt == nil || len(token) != ticketTokenSize {
		rejectStealth(w, r)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 16<<10+1))
	if err != nil || len(body) > 16<<10 {
		rejectStealth(w, r)
		return
	}
	ephDH, err := id.priv.ECDH(ephPub)
	if err != nil {
		rejectStealth(w, r)
		return
	}
	reqKey, respKey := derivePairKeys(ephDH, token, ts, nonceB64)
	plain, err := open(reqKey, nonce, body, requestAAD(ts, r.Method, r.URL.Path, "pair", ephPubB64))
	if err != nil {
		rejectStealth(w, r)
		return
	}

	var req pairRedeemRequest
	if err := json.Unmarshal(plain, &req); err != nil {
		rejectStealth(w, r)
		return
	}
	clientPub, err := ParsePublicKey(req.ClientPub)
	if err != nil {
		rejectStealth(w, r)
		return
	}

	// Atomically burn the one-time ticket so concurrent duplicate redemptions fail.
	s.mu.Lock()
	if s.ticket != pt || !s.now().Before(pt.expiresAt) {
		s.mu.Unlock()
		rejectStealth(w, r)
		return
	}
	if pt.timer != nil {
		pt.timer.Stop()
	}
	s.ticket = nil
	s.mu.Unlock()

	now := s.now()
	name := strings.TrimSpace(req.DeviceName)
	if name == "" {
		name = FingerprintFromPublicKey(clientPub)
	}
	if len(name) > 64 {
		name = name[:64]
	}
	device := PairedDevice{
		ID:          DeviceIDFromPublicKey(clientPub),
		Name:        name,
		PublicKey:   base64.RawURLEncoding.EncodeToString(clientPub.Bytes()),
		Fingerprint: FingerprintFromPublicKey(clientPub),
		PairedAt:    now,
		LastSeenAt:  now,
	}
	if err := s.devices.Upsert(device); err != nil {
		http.Error(w, "store failed", http.StatusInternalServerError)
		return
	}
	s.mu.Lock()
	next := s.snapshotStatusLocked()
	s.mu.Unlock()
	s.publish(next)

	respPlain, err := json.Marshal(pairRedeemResponse{
		OK:         true,
		ServerName: s.serverName,
		DeviceID:   device.ID,
	})
	if err != nil {
		http.Error(w, "encode failed", http.StatusInternalServerError)
		return
	}
	respNonce, sealed, err := seal(respKey, respPlain, responseAAD(nonceB64))
	if err != nil {
		http.Error(w, "seal failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set(headerVersion, wireVersion)
	w.Header().Set(headerNonce, base64.RawURLEncoding.EncodeToString(respNonce))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(sealed)
}

func (s *Server) authenticateDevice(r *http.Request) (device PairedDevice, ts, nonceB64, ephPubB64 string, nonce []byte, reqKey, respKey [32]byte, ok bool) {
	if r.Header.Get(headerVersion) != wireVersion {
		return PairedDevice{}, "", "", "", nil, reqKey, respKey, false
	}
	ts = r.Header.Get(headerTimestamp)
	if err := s.verifyTimestamp(ts); err != nil {
		return PairedDevice{}, "", "", "", nil, reqKey, respKey, false
	}
	nonceB64 = r.Header.Get(headerNonce)
	nonce, err := base64.RawURLEncoding.DecodeString(nonceB64)
	if err != nil || len(nonce) != nonceSize {
		return PairedDevice{}, "", "", "", nil, reqKey, respKey, false
	}
	deviceID := strings.TrimSpace(r.Header.Get(headerDevice))
	if deviceID == "" {
		return PairedDevice{}, "", "", "", nil, reqKey, respKey, false
	}
	device, exists := s.devices.Get(deviceID)
	if !exists {
		return PairedDevice{}, "", "", "", nil, reqKey, respKey, false
	}
	ephPubB64 = r.Header.Get(headerEphemeral)
	ephPub, err := ParsePublicKey(ephPubB64)
	if err != nil {
		return PairedDevice{}, "", "", "", nil, reqKey, respKey, false
	}
	clientPub, err := ParsePublicKey(device.PublicKey)
	if err != nil {
		return PairedDevice{}, "", "", "", nil, reqKey, respKey, false
	}
	id := s.currentIdentity()
	if id == nil {
		return PairedDevice{}, "", "", "", nil, reqKey, respKey, false
	}
	ephDH, err := id.priv.ECDH(ephPub)
	if err != nil {
		return PairedDevice{}, "", "", "", nil, reqKey, respKey, false
	}
	staticDH, err := id.priv.ECDH(clientPub)
	if err != nil {
		return PairedDevice{}, "", "", "", nil, reqKey, respKey, false
	}
	reqKey, respKey = deriveSessionKeys(ephDH, staticDH, device.ID, id.DeviceID(), ts, nonceB64)
	return device, ts, nonceB64, ephPubB64, nonce, reqKey, respKey, true
}

func (s *Server) touchDevice(id string) {
	if s.devices.Touch(id, s.now()) {
		s.mu.Lock()
		next := s.snapshotStatusLocked()
		s.mu.Unlock()
		s.publish(next)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	device, ts, nonceB64, ephPubB64, _, reqKey, respKey, ok := s.authenticateDevice(r)
	if !ok {
		rejectStealth(w, r)
		return
	}
	if !verifyHealthMAC(reqKey, ts, nonceB64, device.ID, ephPubB64, r.Header.Get(headerAuth)) {
		rejectStealth(w, r)
		return
	}
	if !s.claimNonce("h:" + device.ID + ":" + nonceB64) {
		rejectStealth(w, r)
		return
	}
	s.touchDevice(device.ID)
	respPlain, err := json.Marshal(healthResponse{
		OK:         true,
		ModelReady: s.backend != nil && s.backend.Ready(),
		ServerName: s.serverName,
	})
	if err != nil {
		http.Error(w, "encode failed", http.StatusInternalServerError)
		return
	}
	respNonce, sealed, err := seal(respKey, respPlain, responseAAD(nonceB64))
	if err != nil {
		http.Error(w, "seal failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set(headerVersion, wireVersion)
	w.Header().Set(headerNonce, base64.RawURLEncoding.EncodeToString(respNonce))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(sealed)
}

func (s *Server) handleTranscribe(w http.ResponseWriter, r *http.Request) {
	device, ts, nonceB64, ephPubB64, nonce, reqKey, respKey, ok := s.authenticateDevice(r)
	if !ok {
		rejectStealth(w, r)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil || len(body) > maxBodyBytes {
		rejectStealth(w, r)
		return
	}
	plain, err := open(reqKey, nonce, body, requestAAD(ts, r.Method, r.URL.Path, device.ID, ephPubB64))
	if err != nil {
		rejectStealth(w, r)
		return
	}
	if !s.claimNonce("t:" + device.ID + ":" + nonceB64) {
		rejectStealth(w, r)
		return
	}
	s.touchDevice(device.ID)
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
	respNonce, sealed, err := seal(respKey, []byte(text), responseAAD(nonceB64))
	if err != nil {
		http.Error(w, "seal failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set(headerVersion, wireVersion)
	w.Header().Set(headerNonce, base64.RawURLEncoding.EncodeToString(respNonce))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(sealed)
}
