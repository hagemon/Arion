package remoteasr

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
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

// Client sends mutually authenticated, encrypted audio windows to a paired
// remote Arion ASR server.
type Client struct {
	baseURL        string
	transcribeURL  string
	transcribePath string
	healthURL      string
	identity       *Identity
	serverPub      *ecdh.PublicKey
	serverID       string
	staticDH       []byte
	http           *http.Client
	now            func() time.Time
}

// NormalizeEndpoint accepts a base address like http(s)://ip-or-domain:port
// (or a legacy full endpoint path) and returns the clean base URL and all routes.
func NormalizeEndpoint(raw string) (baseURL, transcribeURL, transcribePath, healthURL, pairURL, pairPath string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", "", "", "", "", ErrInvalidURL
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return "", "", "", "", "", "", ErrInvalidURL
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", "", "", "", "", "", ErrInvalidURL
	}
	basePath := strings.TrimRight(u.Path, "/")
	switch {
	case strings.HasSuffix(basePath, TranscribePath):
		basePath = strings.TrimSuffix(basePath, TranscribePath)
	case strings.HasSuffix(basePath, HealthPath):
		basePath = strings.TrimSuffix(basePath, HealthPath)
	case strings.HasSuffix(basePath, PairRedeemPath):
		basePath = strings.TrimSuffix(basePath, PairRedeemPath)
	}
	u.RawQuery = ""
	u.Fragment = ""
	u.Path = basePath

	tu := *u
	tu.Path = basePath + TranscribePath
	hu := *u
	hu.Path = basePath + HealthPath
	pu := *u
	pu.Path = basePath + PairRedeemPath
	return u.String(), tu.String(), tu.Path, hu.String(), pu.String(), pu.Path, nil
}

func newHTTPClient() *http.Client {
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
	return &http.Client{Transport: transport}
}

// PairResult holds the verified server pinning metadata returned after a
// successful one-time pairing ticket redemption.
type PairResult struct {
	BaseURL           string
	ServerPubKey      string
	ServerFingerprint string
	ServerName        string
	DeviceID          string
}

// Pair redeems a one-time pairing ticket against rawURL, registering this
// device's public key with the server and pinning the server's public key.
func Pair(ctx context.Context, rawURL, ticketCode string, identity *Identity, deviceName string) (PairResult, error) {
	return pairWithClient(ctx, newHTTPClient(), time.Now, rawURL, ticketCode, identity, deviceName)
}

func pairWithClient(ctx context.Context, hc *http.Client, now func() time.Time, rawURL, ticketCode string, identity *Identity, deviceName string) (PairResult, error) {
	if identity == nil || identity.priv == nil {
		return PairResult{}, errInvalidIdentity
	}
	baseURL, _, _, _, pairURL, pairPath, err := NormalizeEndpoint(rawURL)
	if err != nil {
		return PairResult{}, err
	}
	serverPub, token, err := ParsePairingTicket(ticketCode)
	if err != nil {
		return PairResult{}, err
	}
	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return PairResult{}, err
	}
	ephPubB64 := base64.RawURLEncoding.EncodeToString(ephPriv.PublicKey().Bytes())
	ephDH, err := ephPriv.ECDH(serverPub)
	if err != nil {
		return PairResult{}, ErrInvalidTicket
	}
	nonce, err := randomBytes(nonceSize)
	if err != nil {
		return PairResult{}, err
	}
	nonceB64 := base64.RawURLEncoding.EncodeToString(nonce)
	ts := strconv.FormatInt(now().UnixMilli(), 10)
	reqKey, respKey := derivePairKeys(ephDH, token, ts, nonceB64)

	name := strings.TrimSpace(deviceName)
	if name == "" {
		name = DefaultDeviceName()
	}
	plain, err := json.Marshal(pairRedeemRequest{
		DeviceName: name,
		ClientPub:  identity.PublicKeyBase64(),
	})
	if err != nil {
		return PairResult{}, err
	}
	sealed, err := sealWithNonce(reqKey, nonce, plain, requestAAD(ts, http.MethodPost, pairPath, "pair", ephPubB64))
	if err != nil {
		return PairResult{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, pairURL, bytes.NewReader(sealed))
	if err != nil {
		return PairResult{}, ErrInvalidURL
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set(headerVersion, wireVersion)
	req.Header.Set(headerTimestamp, ts)
	req.Header.Set(headerNonce, nonceB64)
	req.Header.Set(headerEphemeral, ephPubB64)

	resp, err := hc.Do(req)
	if err != nil {
		return PairResult{}, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusUnauthorized {
		return PairResult{}, ErrPairRejected
	}
	if resp.StatusCode != http.StatusOK {
		return PairResult{}, fmt.Errorf("%w: status %d", ErrUnreachable, resp.StatusCode)
	}
	respNonce, err := base64.RawURLEncoding.DecodeString(resp.Header.Get(headerNonce))
	if err != nil || len(respNonce) != nonceSize {
		return PairResult{}, ErrPairRejected
	}
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return PairResult{}, ErrUnreachable
	}
	decrypted, err := open(respKey, respNonce, respBody, responseAAD(nonceB64))
	if err != nil {
		return PairResult{}, ErrPairRejected
	}
	var out pairRedeemResponse
	if err := json.Unmarshal(decrypted, &out); err != nil || !out.OK {
		return PairResult{}, ErrPairRejected
	}
	return PairResult{
		BaseURL:           baseURL,
		ServerPubKey:      base64.RawURLEncoding.EncodeToString(serverPub.Bytes()),
		ServerFingerprint: FingerprintFromPublicKey(serverPub),
		ServerName:        strings.TrimSpace(out.ServerName),
		DeviceID:          identity.DeviceID(),
	}, nil
}

// NewClient constructs a keep-alive encrypted client for a paired remote server.
func NewClient(rawURL string, identity *Identity, serverPubKeyB64 string) (*Client, error) {
	if identity == nil || identity.priv == nil {
		return nil, errInvalidIdentity
	}
	serverPub, err := ParsePublicKey(serverPubKeyB64)
	if err != nil {
		return nil, errUnauthorized
	}
	staticDH, err := identity.priv.ECDH(serverPub)
	if err != nil {
		return nil, errUnauthorized
	}
	baseURL, tURL, tPath, hURL, _, _, err := NormalizeEndpoint(rawURL)
	if err != nil {
		return nil, err
	}
	return &Client{
		baseURL:        baseURL,
		transcribeURL:  tURL,
		transcribePath: tPath,
		healthURL:      hURL,
		identity:       identity,
		serverPub:      serverPub,
		serverID:       DeviceIDFromPublicKey(serverPub),
		staticDH:       staticDH,
		http:           newHTTPClient(),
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

func (c *Client) prepareRequestKeys() (ts, nonceB64, ephPubB64 string, nonce []byte, reqKey, respKey [32]byte, err error) {
	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", "", nil, reqKey, respKey, err
	}
	ephPubB64 = base64.RawURLEncoding.EncodeToString(ephPriv.PublicKey().Bytes())
	ephDH, err := ephPriv.ECDH(c.serverPub)
	if err != nil {
		return "", "", "", nil, reqKey, respKey, err
	}
	nonce, err = randomBytes(nonceSize)
	if err != nil {
		return "", "", "", nil, reqKey, respKey, err
	}
	nonceB64 = base64.RawURLEncoding.EncodeToString(nonce)
	ts = strconv.FormatInt(c.now().UnixMilli(), 10)
	reqKey, respKey = deriveSessionKeys(ephDH, c.staticDH, c.identity.DeviceID(), c.serverID, ts, nonceB64)
	return ts, nonceB64, ephPubB64, nonce, reqKey, respKey, nil
}

// CheckHealth verifies reachability, mutual authentication, device allowlist status
// and remote model readiness.
func (c *Client) CheckHealth(ctx context.Context) (HealthCode, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.healthURL, nil)
	if err != nil {
		return HealthInvalidURL, err
	}
	ts, nonceB64, ephPubB64, _, reqKey, respKey, err := c.prepareRequestKeys()
	if err != nil {
		return HealthUnreachable, err
	}
	req.Header.Set(headerVersion, wireVersion)
	req.Header.Set(headerDevice, c.identity.DeviceID())
	req.Header.Set(headerEphemeral, ephPubB64)
	req.Header.Set(headerTimestamp, ts)
	req.Header.Set(headerNonce, nonceB64)
	req.Header.Set(headerAuth, healthMAC(reqKey, ts, nonceB64, c.identity.DeviceID(), ephPubB64))

	resp, err := c.http.Do(req)
	if err != nil {
		return HealthUnreachable, err
	}
	defer resp.Body.Close()
	// The server returns stealth 404 on failed auth, revocation, or replay.
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusNotFound {
		return HealthUnauthorized, errUnauthorized
	}
	if resp.StatusCode != http.StatusOK {
		return HealthUnreachable, fmt.Errorf("remote ASR health status %d", resp.StatusCode)
	}
	respNonce, err := base64.RawURLEncoding.DecodeString(resp.Header.Get(headerNonce))
	if err != nil || len(respNonce) != nonceSize {
		return HealthUnauthorized, errUnauthorized
	}
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return HealthUnreachable, err
	}
	decrypted, err := open(respKey, respNonce, respBody, responseAAD(nonceB64))
	if err != nil {
		return HealthUnauthorized, errUnauthorized
	}
	var body healthResponse
	if err := json.Unmarshal(decrypted, &body); err != nil || !body.OK {
		return HealthUnreachable, errors.New("invalid remote ASR health response")
	}
	if !body.ModelReady {
		return HealthModelNotReady, domain.Fail(domain.CodeModelMissing, "remote ASR model not loaded")
	}
	return HealthOK, nil
}

// DecodeDraft satisfies asr.Decoder by encrypting one audio window with a fresh
// ephemeral X25519 exchange, posting it over HTTP keep-alive and decrypting the
// mutually authenticated transcript.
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
	ts, nonceB64, ephPubB64, nonce, reqKey, respKey, err := c.prepareRequestKeys()
	if err != nil {
		return "", err
	}
	sealed, err := sealWithNonce(reqKey, nonce, plain, requestAAD(ts, http.MethodPost, c.transcribePath, c.identity.DeviceID(), ephPubB64))
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.transcribeURL, bytes.NewReader(sealed))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set(headerVersion, wireVersion)
	req.Header.Set(headerDevice, c.identity.DeviceID())
	req.Header.Set(headerEphemeral, ephPubB64)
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
	decrypted, err := open(respKey, respNonce, respBody, responseAAD(nonceB64))
	if err != nil {
		return "", err
	}
	return string(decrypted), nil
}
