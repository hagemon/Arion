// Package remoteasr implements an encrypted client-server bridge so one Arion
// desktop instance can share its resident local ASR model with other Arion
// clients over LAN, Tailscale or any reachable port.
package remoteasr

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math"
	"time"
	"unicode/utf8"
)

const (
	protocolVersion byte = 1

	// TranscribePath is the encrypted audio transcription endpoint.
	TranscribePath = "/v1/asr/transcribe"
	// HealthPath is the authenticated health and readiness endpoint.
	HealthPath = "/v1/asr/health"

	headerVersion   = "X-Arion-ASR-Version"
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
	errInvalidSecret  = errors.New("remote ASR secret is required")
	errInvalidPayload = errors.New("invalid remote ASR payload")
	errUnauthorized   = errors.New("remote ASR authentication failed")
	errReplaySkew     = errors.New("remote ASR timestamp outside allowed window")
)

// GenerateSecret returns a fresh 256-bit random shared key encoded as raw base64url.
func GenerateSecret() (string, error) {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf[:]), nil
}

func deriveKey(secret string) [32]byte {
	return sha256.Sum256([]byte("arion-remote-asr-v1\n" + secret))
}

func seal(key [32]byte, plaintext, aad []byte) (nonce, ciphertext []byte, err error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	ciphertext = aead.Seal(nil, nonce, plaintext, aad)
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

func requestAAD(timestamp, method, path string) []byte {
	return []byte("arion-remote-asr-req-v1\n" + timestamp + "\n" + method + "\n" + path)
}

func responseAAD(reqNonceB64 string) []byte {
	return []byte("arion-remote-asr-resp-v1\n" + reqNonceB64)
}

func healthMAC(key [32]byte, timestamp, nonceB64 string) string {
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte("arion-remote-asr-health-v1\n" + timestamp + "\n" + nonceB64))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func verifyHealthMAC(key [32]byte, timestamp, nonceB64, provided string) bool {
	expected := healthMAC(key, timestamp, nonceB64)
	return hmac.Equal([]byte(expected), []byte(provided))
}

func randomNonceB64() (string, error) {
	var nonce [nonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(nonce[:]), nil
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
