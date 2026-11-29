package remoteasr

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	protocolVersion byte   = 2
	wireVersion            = "2"
	ticketPrefix           = "arion-pair://v1/"
	ticketTokenSize        = 16
	publicKeySize          = 32

	// TranscribePath is the encrypted audio transcription endpoint.
	TranscribePath = "/v1/asr/transcribe"
	// HealthPath is the mutually authenticated health and readiness endpoint.
	HealthPath = "/v1/asr/health"
	// PairRedeemPath is the one-time pairing ticket redemption endpoint.
	PairRedeemPath = "/v1/asr/pair/redeem"

	// DefaultPairingTicketTTL is how long a generated one-time pairing ticket stays valid.
	DefaultPairingTicketTTL = 5 * time.Minute

	headerVersion   = "X-Arion-ASR-Version"
	headerDevice    = "X-Arion-ASR-Device"
	headerEphemeral = "X-Arion-ASR-Ephemeral"
	headerTimestamp = "X-Arion-ASR-Timestamp"
	headerNonce     = "X-Arion-ASR-Nonce"
	headerAuth      = "X-Arion-ASR-Auth"

	maxClockSkew   = 5 * time.Minute
	maxSamples     = 16000 * 35 // 35s at 16 kHz
	maxHotwords    = 128
	maxDraftBytes  = 64 * 1024
	maxBodyBytes   = 2 << 20 // 2 MiB
	nonceSize      = 12
	speechFloorRMS = 0.0079432823 // -42 dBFS RMS
)

var (
	// ErrInvalidURL indicates a malformed remote server address.
	ErrInvalidURL = errors.New("invalid remote ASR URL")
	// ErrInvalidTicket indicates a malformed or unsupported pairing code.
	ErrInvalidTicket = errors.New("invalid remote ASR pairing code")
	// ErrPairRejected indicates the server rejected the pairing code (expired, used, or wrong server).
	ErrPairRejected = errors.New("remote ASR pairing rejected")
	// ErrUnreachable indicates the remote server could not be contacted.
	ErrUnreachable = errors.New("remote ASR server unreachable")

	errInvalidIdentity = errors.New("remote ASR identity is required")
	errInvalidPayload  = errors.New("invalid remote ASR payload")
	errUnauthorized    = errors.New("remote ASR authentication failed")
	errReplaySkew      = errors.New("remote ASR timestamp outside allowed window")
)

// Identity holds a node's persistent X25519 keypair. Both desktop instances
// and future headless CLI servers use the same identity representation.
type Identity struct {
	priv *ecdh.PrivateKey
	pub  *ecdh.PublicKey
}

// GenerateIdentity creates a fresh X25519 node identity.
func GenerateIdentity() (*Identity, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Identity{priv: priv, pub: priv.PublicKey()}, nil
}

// ParseIdentity decodes a persisted base64url X25519 private key.
func ParseIdentity(encoded string) (*Identity, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, errInvalidIdentity
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, errInvalidIdentity
	}
	return &Identity{priv: priv, pub: priv.PublicKey()}, nil
}

// Encode serializes the private key as raw base64url for storage.
func (id *Identity) Encode() string {
	if id == nil || id.priv == nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(id.priv.Bytes())
}

// PublicKey returns the X25519 public key.
func (id *Identity) PublicKey() *ecdh.PublicKey {
	if id == nil {
		return nil
	}
	return id.pub
}

// PublicKeyBase64 returns the raw base64url encoding of the public key.
func (id *Identity) PublicKeyBase64() string {
	if id == nil || id.pub == nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(id.pub.Bytes())
}

// DeviceID returns the stable 16-hex-character identifier derived from the public key.
func (id *Identity) DeviceID() string {
	if id == nil || id.pub == nil {
		return ""
	}
	return DeviceIDFromPublicKey(id.pub)
}

// Fingerprint returns a short human-readable fingerprint (e.g. "A1B2-C3D4").
func (id *Identity) Fingerprint() string {
	if id == nil || id.pub == nil {
		return ""
	}
	return FingerprintFromPublicKey(id.pub)
}

// ParsePublicKey decodes a base64url-encoded 32-byte X25519 public key.
func ParsePublicKey(encoded string) (*ecdh.PublicKey, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil || len(raw) != publicKeySize {
		return nil, errUnauthorized
	}
	pub, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return nil, errUnauthorized
	}
	return pub, nil
}

// DeviceIDFromPublicKey derives the stable 16-hex-char device ID for pub.
func DeviceIDFromPublicKey(pub *ecdh.PublicKey) string {
	if pub == nil {
		return ""
	}
	h := sha256.New()
	_, _ = h.Write([]byte("arion-remote-asr-device-id-v1\n"))
	_, _ = h.Write(pub.Bytes())
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:8])
}

// FingerprintFromPublicKey returns a short uppercase fingerprint like "A1B2-C3D4".
func FingerprintFromPublicKey(pub *ecdh.PublicKey) string {
	id := strings.ToUpper(DeviceIDFromPublicKey(pub))
	if len(id) < 8 {
		return id
	}
	return id[:4] + "-" + id[4:8]
}

// FingerprintFromPublicKeyBase64 returns the display fingerprint of an encoded key.
func FingerprintFromPublicKeyBase64(encoded string) string {
	pub, err := ParsePublicKey(encoded)
	if err != nil {
		return ""
	}
	return FingerprintFromPublicKey(pub)
}

// DefaultDeviceName returns a friendly name for this machine.
func DefaultDeviceName() string {
	host, err := os.Hostname()
	if err != nil {
		return "Arion Device"
	}
	host = strings.TrimSpace(strings.TrimSuffix(host, ".local"))
	if host == "" {
		return "Arion Device"
	}
	if len(host) > 64 {
		host = host[:64]
	}
	return host
}

// PairingTicket is a short-lived single-use enrollment code created by the server.
type PairingTicket struct {
	Code      string
	ExpiresAt time.Time
}

// EncodePairingTicket packs the server public key and 16-byte one-time token into
// an arion-pair://v1/... string.
func EncodePairingTicket(serverPub *ecdh.PublicKey, token []byte) (string, error) {
	if serverPub == nil || len(token) != ticketTokenSize {
		return "", ErrInvalidTicket
	}
	raw := make([]byte, 0, publicKeySize+ticketTokenSize)
	raw = append(raw, serverPub.Bytes()...)
	raw = append(raw, token...)
	return ticketPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// ParsePairingTicket decodes an arion-pair://v1/... code into the server public
// key and one-time token.
func ParsePairingTicket(code string) (serverPub *ecdh.PublicKey, token []byte, err error) {
	trimmed := strings.TrimSpace(code)
	if !strings.HasPrefix(trimmed, ticketPrefix) {
		return nil, nil, ErrInvalidTicket
	}
	payload := strings.TrimPrefix(trimmed, ticketPrefix)
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil || len(raw) != publicKeySize+ticketTokenSize {
		return nil, nil, ErrInvalidTicket
	}
	pub, err := ecdh.X25519().NewPublicKey(raw[:publicKeySize])
	if err != nil {
		return nil, nil, ErrInvalidTicket
	}
	tok := make([]byte, ticketTokenSize)
	copy(tok, raw[publicKeySize:])
	return pub, tok, nil
}

func derivePairKeys(ephemeralDH, token []byte, ts, nonceB64 string) (reqKey, respKey [32]byte) {
	hReq := sha256.New()
	_, _ = hReq.Write([]byte("arion-remote-asr-v2-pair-req\n"))
	_, _ = hReq.Write(ephemeralDH)
	_, _ = hReq.Write(token)
	_, _ = hReq.Write([]byte("\n" + ts + "\n" + nonceB64))
	copy(reqKey[:], hReq.Sum(nil))

	hResp := sha256.New()
	_, _ = hResp.Write([]byte("arion-remote-asr-v2-pair-resp\n"))
	_, _ = hResp.Write(ephemeralDH)
	_, _ = hResp.Write(token)
	_, _ = hResp.Write([]byte("\n" + nonceB64))
	copy(respKey[:], hResp.Sum(nil))
	return reqKey, respKey
}

func deriveSessionKeys(ephemeralDH, staticDH []byte, clientID, serverID, ts, nonceB64 string) (reqKey, respKey [32]byte) {
	hReq := sha256.New()
	_, _ = hReq.Write([]byte("arion-remote-asr-v2-req\n"))
	_, _ = hReq.Write(ephemeralDH)
	_, _ = hReq.Write(staticDH)
	_, _ = hReq.Write([]byte("\n" + clientID + "\n" + serverID + "\n" + ts + "\n" + nonceB64))
	copy(reqKey[:], hReq.Sum(nil))

	hResp := sha256.New()
	_, _ = hResp.Write([]byte("arion-remote-asr-v2-resp\n"))
	_, _ = hResp.Write(ephemeralDH)
	_, _ = hResp.Write(staticDH)
	_, _ = hResp.Write([]byte("\n" + clientID + "\n" + serverID + "\n" + nonceB64))
	copy(respKey[:], hResp.Sum(nil))
	return reqKey, respKey
}

func sealWithNonce(key [32]byte, nonce, plaintext, aad []byte) ([]byte, error) {
	if len(nonce) != nonceSize {
		return nil, errInvalidPayload
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce, plaintext, aad), nil
}

func seal(key [32]byte, plaintext, aad []byte) (nonce, ciphertext []byte, err error) {
	nonce = make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	ciphertext, err = sealWithNonce(key, nonce, plaintext, aad)
	if err != nil {
		return nil, nil, err
	}
	return nonce, ciphertext, nil
}

func open(key [32]byte, nonce, ciphertext, aad []byte) ([]byte, error) {
	if len(nonce) != nonceSize {
		return nil, errUnauthorized
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, errUnauthorized
	}
	return plain, nil
}

func requestAAD(timestamp, method, path, deviceID, ephPubB64 string) []byte {
	return []byte(fmt.Sprintf("arion-remote-asr-req-v2\n%s\n%s\n%s\n%s\n%s", timestamp, method, path, deviceID, ephPubB64))
}

func responseAAD(reqNonceB64 string) []byte {
	return []byte("arion-remote-asr-resp-v2\n" + reqNonceB64)
}

func healthMAC(key [32]byte, timestamp, nonceB64, deviceID, ephPubB64 string) string {
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte("arion-remote-asr-health-v2\n" + timestamp + "\n" + nonceB64 + "\n" + deviceID + "\n" + ephPubB64))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func verifyHealthMAC(key [32]byte, timestamp, nonceB64, deviceID, ephPubB64, provided string) bool {
	expected := healthMAC(key, timestamp, nonceB64, deviceID, ephPubB64)
	return hmac.Equal([]byte(expected), []byte(provided))
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

type transcribePayload struct {
	SampleRate int
	Draft      string
	Hotwords   []string
	Samples    []float32
}

// encodePayload serializes a transcription request as compact binary with PCM16 LE samples.
func encodePayload(p transcribePayload) ([]byte, error) {
	if len(p.Samples) > maxSamples || len(p.Draft) > maxDraftBytes || len(p.Hotwords) > maxHotwords {
		return nil, errInvalidPayload
	}
	size := 1 + 4 + 4 + len(p.Draft) + 2 + 4 + len(p.Samples)*2
	for _, hw := range p.Hotwords {
		if len(hw) > math.MaxUint16 {
			return nil, errInvalidPayload
		}
		size += 2 + len(hw)
	}
	buf := make([]byte, 0, size)
	buf = append(buf, protocolVersion)
	buf = binary.BigEndian.AppendUint32(buf, uint32(p.SampleRate))
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(p.Draft)))
	buf = append(buf, p.Draft...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(p.Hotwords)))
	for _, hw := range p.Hotwords {
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(hw)))
		buf = append(buf, hw...)
	}
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(p.Samples)))
	for _, x := range p.Samples {
		if math.IsNaN(float64(x)) || math.IsInf(float64(x), 0) {
			return nil, errInvalidPayload
		}
		x = max(-1, min(1, x))
		sample := int16(max(-32768, min(32767, math.Round(float64(x)*32768))))
		buf = binary.LittleEndian.AppendUint16(buf, uint16(sample))
	}
	return buf, nil
}

func decodePayload(raw []byte) (transcribePayload, error) {
	if len(raw) < 1+4+4+2+4 || raw[0] != protocolVersion {
		return transcribePayload{}, errInvalidPayload
	}
	pos := 1
	readU32 := func() (uint32, bool) {
		if pos+4 > len(raw) {
			return 0, false
		}
		v := binary.BigEndian.Uint32(raw[pos : pos+4])
		pos += 4
		return v, true
	}
	readU16 := func() (uint16, bool) {
		if pos+2 > len(raw) {
			return 0, false
		}
		v := binary.BigEndian.Uint16(raw[pos : pos+2])
		pos += 2
		return v, true
	}
	sampleRate, ok := readU32()
	if !ok || sampleRate != 16000 {
		return transcribePayload{}, errInvalidPayload
	}
	draftLen, ok := readU32()
	if !ok || int(draftLen) > maxDraftBytes || pos+int(draftLen) > len(raw) {
		return transcribePayload{}, errInvalidPayload
	}
	draft := string(raw[pos : pos+int(draftLen)])
	if !utf8.ValidString(draft) {
		return transcribePayload{}, errInvalidPayload
	}
	pos += int(draftLen)
	hwCount, ok := readU16()
	if !ok || int(hwCount) > maxHotwords {
		return transcribePayload{}, errInvalidPayload
	}
	var hotwords []string
	if hwCount > 0 {
		hotwords = make([]string, 0, hwCount)
		for range hwCount {
			l, ok := readU16()
			if !ok || pos+int(l) > len(raw) {
				return transcribePayload{}, errInvalidPayload
			}
			word := string(raw[pos : pos+int(l)])
			if !utf8.ValidString(word) {
				return transcribePayload{}, errInvalidPayload
			}
			pos += int(l)
			hotwords = append(hotwords, word)
		}
	}
	sampleCount, ok := readU32()
	if !ok || int(sampleCount) > maxSamples || pos+int(sampleCount)*2 != len(raw) {
		return transcribePayload{}, errInvalidPayload
	}
	samples := make([]float32, sampleCount)
	for i := range samples {
		v := int16(binary.LittleEndian.Uint16(raw[pos : pos+2]))
		pos += 2
		samples[i] = float32(v) / 32768.0
	}
	return transcribePayload{SampleRate: int(sampleRate), Draft: draft, Hotwords: hotwords, Samples: samples}, nil
}

// hasSpeech checks whether any 20ms span reaches the -42 dBFS speech floor.
// Quiet windows return empty locally without a network round trip.
func hasSpeech(samples []float32) bool {
	if len(samples) == 0 {
		return false
	}
	const span = 320 // 20 ms at 16 kHz
	for start := 0; start < len(samples); start += span {
		end := min(len(samples), start+span)
		var energy float64
		for _, s := range samples[start:end] {
			energy += float64(s) * float64(s)
		}
		if math.Sqrt(energy/float64(end-start)) >= speechFloorRMS {
			return true
		}
	}
	return false
}
