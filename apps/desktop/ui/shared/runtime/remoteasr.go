package runtime

import (
	"strings"
	"time"

	"arion.local/core/application"
)

// Re-exported custom prompt and remote ASR constants.
const (
	LocalPolishContextTokens        = application.LocalPolishContextTokens
	MaxLocalCustomPolishPromptRunes = application.MaxLocalCustomPolishPromptRunes
	MaxCloudCustomPolishPromptRunes = application.MaxCloudCustomPolishPromptRunes
	DefaultRemoteASRPort            = application.DefaultRemoteASRPort
)

type RemoteASRPreferences = application.RemoteASRPreferences

// RemoteASR status codes.
const (
	RemoteASRTestOK              = "ok"
	RemoteASRPairedOK            = "paired"
	RemoteASRPairInvalidTicket   = "pair_invalid_ticket"
	RemoteASRPairRejected        = "pair_rejected"
	RemoteASRTestModelNotReady   = "model_not_ready"
	RemoteASRTestUnauthorized    = "unauthorized"
	RemoteASRTestUnreachable     = "unreachable"
	RemoteASRTestInvalidURL      = "invalid_url"
	RemoteASRStoreFailed         = "store_failed"
	RemoteASRServerFailIdentity  = "identity_missing"
	RemoteASRServerFailPort      = "port_invalid"
	RemoteASRServerFailPortInUse = "port_in_use"
	RemoteASRServerFailListen    = "listen_failed"
)

// RemoteASRDevice is one paired client device shown in the server's allowlist.
type RemoteASRDevice struct {
	ID          string
	Name        string
	Fingerprint string
	PairedAt    time.Time
	LastSeenAt  time.Time
}

// RemoteASR projects remote ASR client pairing/connectivity and the local
// embedded ASR service status for Settings.
type RemoteASR struct {
	ClientHasIdentity       bool
	ClientDeviceName        string
	ClientServerFingerprint string
	ClientPairing           bool
	ClientTesting           bool
	ClientStatus            string

	ServerRunning         bool
	ServerPort            int
	ServerHostFingerprint string
	ServerTicketCode      string
	ServerTicketExpiresAt time.Time
	ServerDevices         []RemoteASRDevice
	ServerFailure         string
}

// ClientPaired reports whether a remote server is paired (pinned public key,
// address and local client identity all present).
func (r RemoteASR) ClientPaired(prefs RemoteASRPreferences) bool {
	return strings.TrimSpace(prefs.RemoteURL) != "" &&
		strings.TrimSpace(prefs.ServerPubKey) != "" &&
		r.ClientHasIdentity
}

// ClientConfigured reports whether a remote endpoint is paired and ready to call.
func (r RemoteASR) ClientConfigured(prefs RemoteASRPreferences) bool {
	return r.ClientPaired(prefs)
}

// RecognitionReady reports whether dictation can start via either the local
// resident model or an enabled paired remote ASR endpoint.
func RecognitionReady(s *State) bool {
	if s == nil {
		return false
	}
	if s.Model.State == ModelReady {
		return true
	}
	return s.Preferences.RemoteASR.ClientEnabled && s.RemoteASR.ClientConfigured(s.Preferences.RemoteASR)
}
