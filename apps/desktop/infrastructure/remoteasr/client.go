package remoteasr

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"arion.local/core/domain"
)

// Client sends encrypted audio windows to a remote Arion ASR service.
type Client struct {
	transcribeURL  string
	transcribePath string
	healthURL      string
	key            [32]byte
	http           *http.Client
	now            func() time.Time
}

// NormalizeEndpoint accepts either a base URL (http://host:port) or the full
// transcribe URL (http://host:port/v1/asr/transcribe) and returns both routes.
func NormalizeEndpoint(raw string) (transcribeURL, transcribePath, healthURL string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", "", errors.New("empty remote ASR URL")
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return "", "", "", errors.New("invalid remote ASR URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", "", "", errors.New("unsupported remote ASR URL scheme")
	}
	basePath := strings.TrimRight(u.Path, "/")
	switch {
	case strings.HasSuffix(basePath, TranscribePath):
		basePath = strings.TrimSuffix(basePath, TranscribePath)
	case strings.HasSuffix(basePath, HealthPath):
		basePath = strings.TrimSuffix(basePath, HealthPath)
	}
	u.RawQuery = ""
	u.Fragment = ""
	tu := *u
	tu.Path = basePath + TranscribePath
	hu := *u
	hu.Path = basePath + HealthPath
	return tu.String(), tu.Path, hu.String(), nil
}

// NewClient constructs a keep-alive encrypted client for one remote endpoint.
func NewClient(rawURL, secret string) (*Client, error) {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return nil, errInvalidSecret
	}
	tURL, tPath, hURL, err := NormalizeEndpoint(rawURL)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   2 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	return &Client{
		transcribeURL:  tURL,
		transcribePath: tPath,
		healthURL:      hURL,
		key:            deriveKey(secret),
		http:           &http.Client{Transport: transport},
		now:            time.Now,
	}, nil
}

// HealthCode classifies a remote connection test outcome.
type HealthCode string

const (
	HealthOK            HealthCode = "ok"
	HealthModelNotReady HealthCode = "model_not_ready"
	HealthUnauthorized  HealthCode = "unauthorized"
	HealthUnreachable   HealthCode = "unreachable"
	HealthInvalidURL    HealthCode = "invalid_url"
)

// CheckHealth verifies reachability, secret key authentication and remote model readiness.
func (c *Client) CheckHealth(ctx context.Context) (HealthCode, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.healthURL, nil)
	if err != nil {
		return HealthInvalidURL, err
	}
	nonceB64, err := randomNonceB64()
	if err != nil {
		return HealthUnreachable, err
	}
	ts := strconv.FormatInt(c.now().UnixMilli(), 10)
	req.Header.Set(headerTimestamp, ts)
	req.Header.Set(headerNonce, nonceB64)
	req.Header.Set(headerAuth, healthMAC(c.key, ts, nonceB64))
	resp, err := c.http.Do(req)
	if err != nil {
		return HealthUnreachable, err
	}
	defer resp.Body.Close()
	// The server returns stealth 404 on failed auth/replay to avoid fingerprinting.
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusNotFound {
		return HealthUnauthorized, errUnauthorized
	}
	if resp.StatusCode != http.StatusOK {
		return HealthUnreachable, fmt.Errorf("remote ASR health status %d", resp.StatusCode)
	}
	var body struct {
		OK         bool `json:"ok"`
		ModelReady bool `json:"model_ready"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&body); err != nil || !body.OK {
		return HealthUnreachable, errors.New("invalid remote ASR health response")
	}
	if !body.ModelReady {
		return HealthModelNotReady, domain.Fail(domain.CodeModelMissing, "remote ASR model not loaded")
	}
	return HealthOK, nil
}

// DecodeDraft satisfies asr.Decoder by encrypting one audio window, posting it
// over HTTP keep-alive and decrypting the returned transcript.
func (c *Client) DecodeDraft(ctx context.Context, samples []float32, draft string, hotwords ...string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !hasSpeech(samples) {
		return "", nil
	}
	plain, err := encodePayload(transcribePayload{
		SampleRate: 16000,
		Draft:      draft,
		Hotwords:   hotwords,
		Samples:    samples,
	})
	if err != nil {
		return "", domain.Fail(domain.CodeContractUnsupported, "invalid remote ASR payload")
	}
	ts := strconv.FormatInt(c.now().UnixMilli(), 10)
	nonce, sealed, err := seal(c.key, plain, requestAAD(ts, http.MethodPost, c.transcribePath))
	if err != nil {
		return "", err
	}
	nonceB64 := base64.RawURLEncoding.EncodeToString(nonce)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.transcribeURL, bytes.NewReader(sealed))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set(headerVersion, "1")
	req.Header.Set(headerTimestamp, ts)
	req.Header.Set(headerNonce, nonceB64)
	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusNotFound {
		return "", errUnauthorized
	}
	if resp.StatusCode == http.StatusServiceUnavailable {
		return "", domain.Fail(domain.CodeModelMissing, "remote ASR model not loaded")
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("remote ASR status %d", resp.StatusCode)
	}
	respNonce, err := base64.RawURLEncoding.DecodeString(resp.Header.Get(headerNonce))
	if err != nil || len(respNonce) != nonceSize {
		return "", errInvalidPayload
	}
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	if err != nil {
		return "", err
	}
	decrypted, err := open(c.key, respNonce, respBody, responseAAD(nonceB64))
	if err != nil {
		return "", err
	}
	return string(decrypted), nil
}
