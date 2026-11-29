package remoteasr

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"arion.local/core/contracts"
	"arion.local/core/domain"
	"arion.local/core/domain/ports"
)

type stubBackend struct {
	mu       sync.Mutex
	ready    bool
	calls    int
	lastHW   []string
	response string
}

func (b *stubBackend) Ready() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.ready
}

func (b *stubBackend) DecodeDraft(_ context.Context, _ []float32, _ string, hotwords ...string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.ready {
		return "", domain.Fail(domain.CodeModelMissing, "local model missing")
	}
	b.calls++
	b.lastHW = append([]string(nil), hotwords...)
	return b.response, nil
}

func (b *stubBackend) NewRecognizer(_ context.Context, _ ports.RecognitionRequest) (ports.Recognizer, error) {
	if !b.Ready() {
		return nil, domain.Fail(domain.CodeModelMissing, "local model missing")
	}
	return &stubRecognizer{text: b.response}, nil
}

func (b *stubBackend) Finalize(_ context.Context, req ports.FinalizeRequest) (string, error) {
	if !b.Ready() {
		return "", domain.Fail(domain.CodeModelMissing, "local model missing")
	}
	return req.Draft, nil
}

type stubRecognizer struct{ text string }

func (r *stubRecognizer) Accept(context.Context, contracts.Frame) error { return nil }
func (r *stubRecognizer) Partial(context.Context) (contracts.Draft, error) {
	return contracts.Draft{Text: r.text}, nil
}
func (r *stubRecognizer) Finish(context.Context) (contracts.Draft, error) {
	return contracts.Draft{Text: r.text}, nil
}
func (r *stubRecognizer) Close() error { return nil }

func speechSamples() []float32 {
	out := make([]float32, 1600)
	for i := range out {
		if i%2 == 0 {
			out[i] = 0.25
		} else {
			out[i] = -0.25
		}
	}
	return out
}

func directHTTPClient() *http.Client {
	return &http.Client{Transport: &http.Transport{}}
}

func TestOneTimeTicketPairingRoundTripAndRevocation(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "paired_devices.json")
	devStore, err := OpenFileDeviceStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	serverID, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	clientA, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	clientB, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}

	backend := &stubBackend{ready: true, response: "hello from mac mini"}
	srv := NewServer(backend, devStore)
	if err := srv.Configure(true, 18981, serverID); err != nil {
		t.Fatalf("server start failed: %v", err)
	}
	defer srv.Close()

	baseURL := fmt.Sprintf("http://127.0.0.1:%d", srv.Status().Port)

	// Pair device A with a one-time ticket.
	ticketA, err := srv.CreatePairingTicket(5 * time.Minute)
	if err != nil {
		t.Fatalf("create ticket A: %v", err)
	}
	resA, err := pairWithClient(context.Background(), directHTTPClient(), time.Now, baseURL, ticketA.Code, clientA, "MacBook Pro")
	if err != nil {
		t.Fatalf("pair A failed: %v", err)
	}
	if resA.ServerPubKey != serverID.PublicKeyBase64() {
		t.Fatalf("pinned server key mismatch")
	}

	// Reusing the same ticket must fail (burned immediately on redemption).
	if _, err := pairWithClient(context.Background(), directHTTPClient(), time.Now, baseURL, ticketA.Code, clientB, "Second Mac"); !errors.Is(err, ErrPairRejected) {
		t.Fatalf("expected ErrPairRejected on ticket reuse, got %v", err)
	}

	// Pair device B with a fresh ticket.
	ticketB, err := srv.CreatePairingTicket(5 * time.Minute)
	if err != nil {
		t.Fatalf("create ticket B: %v", err)
	}
	resB, err := pairWithClient(context.Background(), directHTTPClient(), time.Now, baseURL, ticketB.Code, clientB, "MacBook Air")
	if err != nil {
		t.Fatalf("pair B failed: %v", err)
	}

	// Both devices work independently.
	cA, err := NewClient(resA.BaseURL, clientA, resA.ServerPubKey)
	if err != nil {
		t.Fatal(err)
	}
	cA.http = directHTTPClient()
	cB, err := NewClient(resB.BaseURL, clientB, resB.ServerPubKey)
	if err != nil {
		t.Fatal(err)
	}
	cB.http = directHTTPClient()

	if code, err := cA.CheckHealth(context.Background()); err != nil || code != HealthOK {
		t.Fatalf("health A failed: code=%s err=%v", code, err)
	}
	text, err := cA.DecodeDraft(context.Background(), speechSamples(), "", "Arion", "MyGo")
	if err != nil {
		t.Fatalf("decode A failed: %v", err)
	}
	if text != "hello from mac mini" {
		t.Fatalf("got %q, want %q", text, "hello from mac mini")
	}

	// Revoking A blocks A immediately while B continues working unaffected!
	if err := srv.RevokeDevice(clientA.DeviceID()); err != nil {
		t.Fatalf("revoke A: %v", err)
	}
	if code, _ := cA.CheckHealth(context.Background()); code != HealthUnauthorized {
		t.Fatalf("revoked device A should be unauthorized, got %s", code)
	}
	if code, err := cB.CheckHealth(context.Background()); err != nil || code != HealthOK {
		t.Fatalf("device B should remain healthy after revoking A: code=%s err=%v", code, err)
	}

	// Reloading paired_devices.json from disk preserves B and keeps A revoked.
	reloaded, err := OpenFileDeviceStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reloaded.Get(clientA.DeviceID()); ok {
		t.Fatal("revoked device A reappeared after reload")
	}
	if d, ok := reloaded.Get(clientB.DeviceID()); !ok || d.Name != "MacBook Air" {
		t.Fatalf("device B missing after reload: ok=%v device=%+v", ok, d)
	}
}

func TestRouterFallsBackToLocalAndFailsWhenLocalMissing(t *testing.T) {
	localReady := &stubBackend{ready: true, response: "local transcript"}
	router := NewRouter(localReady)
	clientID, _ := GenerateIdentity()
	serverID, _ := GenerateIdentity()
	if err := router.Configure(true, "http://127.0.0.1:1", clientID, serverID.PublicKeyBase64()); err != nil {
		t.Fatal(err)
	}
	rec, err := router.NewRecognizer(context.Background(), ports.RecognitionRequest{})
	if err != nil {
		t.Fatalf("expected fallback to local recognizer, got err=%v", err)
	}
	got, err := rec.Finish(context.Background())
	if err != nil || got.Text != "local transcript" {
		t.Fatalf("fallback finish got (%+v, %v)", got, err)
	}

	localMissing := &stubBackend{ready: false}
	routerMissing := NewRouter(localMissing)
	_ = routerMissing.Configure(true, "http://127.0.0.1:1", clientID, serverID.PublicKeyBase64())
	if _, err := routerMissing.NewRecognizer(context.Background(), ports.RecognitionRequest{}); domain.CodeOf(err) != domain.CodeModelMissing {
		t.Fatalf("expected MODEL_MISSING when remote unreachable and local missing, got %v", err)
	}
}

func TestStealth404AndReplayRejection(t *testing.T) {
	serverID, _ := GenerateIdentity()
	clientID, _ := GenerateIdentity()
	backend := &stubBackend{ready: true, response: "ok"}
	srv := NewServer(backend, nil)
	if err := srv.Configure(true, 18982, serverID); err != nil {
		t.Fatalf("server start failed: %v", err)
	}
	defer srv.Close()

	baseURL := fmt.Sprintf("http://127.0.0.1:%d", srv.Status().Port)
	hc := directHTTPClient()

	// Unauthenticated probes on all routes get plain 404 Not Found.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, HealthPath},
		{http.MethodPost, TranscribePath},
		{http.MethodPost, PairRedeemPath},
	} {
		req, _ := http.NewRequest(tc.method, baseURL+tc.path, bytes.NewReader([]byte("probe")))
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s %s unauthenticated status = %d, want 404", tc.method, tc.path, resp.StatusCode)
		}
	}

	// Pair client, then capture and replay a signed transcribe request.
	ticket, err := srv.CreatePairingTicket(5 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	res, err := pairWithClient(context.Background(), hc, time.Now, baseURL, ticket.Code, clientID, "ReplayTester")
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(res.BaseURL, clientID, res.ServerPubKey)
	if err != nil {
		t.Fatal(err)
	}
	client.http = hc

	plain, err := encodePayload(transcribePayload{SampleRate: 16000, Samples: speechSamples()})
	if err != nil {
		t.Fatal(err)
	}
	ts, nonceB64, ephPubB64, nonce, reqKey, _, err := client.prepareRequestKeys()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := sealWithNonce(reqKey, nonce, plain, requestAAD(ts, http.MethodPost, TranscribePath, clientID.DeviceID(), ephPubB64))
	if err != nil {
		t.Fatal(err)
	}
	sendOnce := func() int {
		req, _ := http.NewRequest(http.MethodPost, baseURL+TranscribePath, bytes.NewReader(sealed))
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set(headerVersion, wireVersion)
		req.Header.Set(headerDevice, clientID.DeviceID())
		req.Header.Set(headerEphemeral, ephPubB64)
		req.Header.Set(headerTimestamp, ts)
		req.Header.Set(headerNonce, nonceB64)
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if code := sendOnce(); code != http.StatusOK {
		t.Fatalf("first valid transcribe = %d, want 200", code)
	}
	if code := sendOnce(); code != http.StatusNotFound {
		t.Fatalf("replayed transcribe = %d, want stealth 404", code)
	}
}

func TestNormalizeEndpointAcceptsSimpleHostPort(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"192.168.1.10:18765", "http://192.168.1.10:18765"},
		{"http://192.168.1.10:18765/", "http://192.168.1.10:18765"},
		{"https://asr.example.com", "https://asr.example.com"},
		{"http://100.64.0.2:18765/v1/asr/transcribe", "http://100.64.0.2:18765"},
	}
	for _, tc := range cases {
		base, tURL, _, hURL, pURL, _, err := NormalizeEndpoint(tc.in)
		if err != nil {
			t.Fatalf("NormalizeEndpoint(%q) err=%v", tc.in, err)
		}
		if base != tc.want || !strings.HasSuffix(tURL, TranscribePath) || !strings.HasSuffix(hURL, HealthPath) || !strings.HasSuffix(pURL, PairRedeemPath) {
			t.Fatalf("NormalizeEndpoint(%q) = (%q, %q, %q, %q)", tc.in, base, tURL, hURL, pURL)
		}
	}
}
