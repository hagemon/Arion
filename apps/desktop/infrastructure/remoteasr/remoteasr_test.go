package remoteasr

import (
	"bytes"
	"context"
	"encoding/base64"
	"math"
	"net/http"
	"strconv"
	"testing"
	"time"

	"arion.local/core/contracts"
	"arion.local/core/domain"
	"arion.local/core/domain/ports"
)

type fakeBackend struct {
	ready     bool
	text      string
	err       error
	lastDraft string
	lastHW    []string
	calls     int
}

func (f *fakeBackend) Ready() bool { return f.ready }

func (f *fakeBackend) DecodeDraft(_ context.Context, _ []float32, draft string, hotwords ...string) (string, error) {
	f.calls++
	f.lastDraft = draft
	f.lastHW = append([]string(nil), hotwords...)
	return f.text, f.err
}

func (f *fakeBackend) NewRecognizer(_ context.Context, req ports.RecognitionRequest) (ports.Recognizer, error) {
	if !f.ready {
		return nil, domain.Fail(domain.CodeModelMissing, "no verified model loaded")
	}
	return &fakeRecognizer{id: req.Identity, text: f.text}, nil
}

func (f *fakeBackend) Finalize(_ context.Context, req ports.FinalizeRequest) (string, error) {
	return req.Draft, nil
}

type fakeRecognizer struct {
	id   contracts.Identity
	text string
}

func (r *fakeRecognizer) Accept(context.Context, contracts.Frame) error  { return nil }
func (r *fakeRecognizer) Partial(context.Context) (contracts.Draft, error) {
	return contracts.Draft{Identity: r.id, Text: r.text}, nil
}
func (r *fakeRecognizer) Finish(context.Context) (contracts.Draft, error) {
	return contracts.Draft{Identity: r.id, Text: r.text, Final: true}, nil
}
func (r *fakeRecognizer) Close() error { return nil }

func loudSamples(n int) []float32 {
	out := make([]float32, n)
	for i := range out {
		out[i] = float32(0.25 * math.Sin(float64(i)*0.1))
	}
	return out
}

func TestEncryptedRoundTripAndAuth(t *testing.T) {
	secret, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	backend := &fakeBackend{ready: true, text: "hello from mac mini"}
	srv := NewServer(backend)
	defer srv.Close()
	if err := srv.Configure(true, 18991, secret); err != nil {
		t.Fatal(err)
	}
	url := srv.Status().URL
	client, err := NewClient(url, secret)
	if err != nil {
		t.Fatal(err)
	}
	code, err := client.CheckHealth(context.Background())
	if err != nil || code != HealthOK {
		t.Fatalf("health = (%s, %v), want ok", code, err)
	}
	text, err := client.DecodeDraft(context.Background(), loudSamples(1600), "hel", "Arion", "Qwen")
	if err != nil {
		t.Fatal(err)
	}
	if text != "hello from mac mini" {
		t.Fatalf("text = %q", text)
	}
	if backend.lastDraft != "hel" || len(backend.lastHW) != 2 || backend.lastHW[0] != "Arion" {
		t.Fatalf("backend saw draft=%q hotwords=%v", backend.lastDraft, backend.lastHW)
	}

	// Wrong secret must be rejected explicitly.
	wrong, err := NewClient(url, "wrong-secret-key")
	if err != nil {
		t.Fatal(err)
	}
	if code, err := wrong.CheckHealth(context.Background()); err == nil || code != HealthUnauthorized {
		t.Fatalf("wrong secret health = (%s, %v), want unauthorized", code, err)
	}
	if _, err := wrong.DecodeDraft(context.Background(), loudSamples(1600), ""); err == nil {
		t.Fatal("wrong secret decode succeeded")
	}

	// Quiet audio is filtered on the client without hitting the server.
	callsBefore := backend.calls
	if quiet, err := client.DecodeDraft(context.Background(), make([]float32, 1600), ""); err != nil || quiet != "" {
		t.Fatalf("quiet = (%q, %v)", quiet, err)
	}
	if backend.calls != callsBefore {
		t.Fatal("quiet audio should not reach remote server")
	}
}

func TestRouterFallsBackToLocalAndFailsWhenLocalMissing(t *testing.T) {
	localReady := &fakeBackend{ready: true, text: "local fallback"}
	router := NewRouter(localReady)
	// Point to an unreachable port.
	if err := router.Configure(true, "http://127.0.0.1:1", "some-secret"); err != nil {
		t.Fatal(err)
	}
	rec, err := router.NewRecognizer(context.Background(), ports.RecognitionRequest{})
	if err != nil {
		t.Fatalf("expected fallback to ready local model, got %v", err)
	}
	defer rec.Close()
	draft, err := rec.Finish(context.Background())
	if err != nil || draft.Text != "local fallback" {
		t.Fatalf("fallback draft = (%q, %v)", draft.Text, err)
	}

	// When local has no model and remote is unreachable, fail explicitly with MODEL_MISSING.
	localMissing := &fakeBackend{ready: false}
	router2 := NewRouter(localMissing)
	if err := router2.Configure(true, "http://127.0.0.1:1", "some-secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := router2.NewRecognizer(context.Background(), ports.RecognitionRequest{}); domain.CodeOf(err) != domain.CodeModelMissing {
		t.Fatalf("expected MODEL_MISSING when remote fails and local is absent, got %v", err)
	}
}

func TestStealth404AndReplayRejection(t *testing.T) {
	secret, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	backend := &fakeBackend{ready: true, text: "once only"}
	srv := NewServer(backend)
	defer srv.Close()
	if err := srv.Configure(true, 18992, secret); err != nil {
		t.Fatal(err)
	}
	tURL, tPath, hURL, err := NormalizeEndpoint("http://127.0.0.1:18992")
	if err != nil {
		t.Fatal(err)
	}
	direct := &http.Client{Transport: &http.Transport{}}

	// Unauthenticated probe gets a stealth 404 with no Arion headers.
	resp, err := direct.Get(hURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unauthenticated health status = %d, want 404", resp.StatusCode)
	}
	if resp.Header.Get(headerVersion) != "" || resp.Header.Get(headerNonce) != "" {
		t.Fatalf("stealth 404 leaked headers: %v", resp.Header)
	}

	// Capture one valid encrypted transcribe request and replay it.
	key := deriveKey(secret)
	plain, err := encodePayload(transcribePayload{SampleRate: 16000, Samples: loudSamples(1600)})
	if err != nil {
		t.Fatal(err)
	}
	ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
	nonce, sealed, err := seal(key, plain, requestAAD(ts, http.MethodPost, tPath))
	if err != nil {
		t.Fatal(err)
	}
	nonceB64 := base64.RawURLEncoding.EncodeToString(nonce)
	sendTranscribe := func() int {
		req, err := http.NewRequest(http.MethodPost, tURL, bytes.NewReader(sealed))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set(headerVersion, "1")
		req.Header.Set(headerTimestamp, ts)
		req.Header.Set(headerNonce, nonceB64)
		r, err := direct.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}
	if status := sendTranscribe(); status != http.StatusOK {
		t.Fatalf("first valid transcribe status = %d, want 200", status)
	}
	if status := sendTranscribe(); status != http.StatusNotFound {
		t.Fatalf("replayed transcribe status = %d, want stealth 404", status)
	}

	// Capture one valid health request and replay it.
	hNonce, err := randomNonceB64()
	if err != nil {
		t.Fatal(err)
	}
	hMAC := healthMAC(key, ts, hNonce)
	sendHealth := func() int {
		req, err := http.NewRequest(http.MethodGet, hURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(headerTimestamp, ts)
		req.Header.Set(headerNonce, hNonce)
		req.Header.Set(headerAuth, hMAC)
		r, err := direct.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}
	if status := sendHealth(); status != http.StatusOK {
		t.Fatalf("first valid health status = %d, want 200", status)
	}
	if status := sendHealth(); status != http.StatusNotFound {
		t.Fatalf("replayed health status = %d, want stealth 404", status)
	}
}
