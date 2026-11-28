package runtime

import (
	"strings"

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
	RemoteASRTestOK            = "ok"
	RemoteASRTestModelNotReady = "model_not_ready"
	RemoteASRTestUnauthorized  = "unauthorized"
	RemoteASRTestUnreachable   = "unreachable"
	RemoteASRTestInvalidURL    = "invalid_url"
	RemoteASRStoreFailed       = "store_failed"

	RemoteASRServerFailSecret    = "secret_missing"
	RemoteASRServerFailPort      = "port_invalid"
	RemoteASRServerFailPortInUse = "port_in_use"
	RemoteASRServerFailListen    = "listen_failed"
)

// RemoteASR projects remote ASR client connectivity and the local embedded ASR
// service status for Settings.
type RemoteASR struct {
	ClientHasKey  bool
	ClientTesting bool
	ClientStatus  string

	ServerRunning bool
	ServerPort    int
	ServerURL     string
	ServerHasKey  bool
	ServerKey     string
	ServerFailure string
}

// ClientConfigured reports whether a remote URL and client secret key are saved.
func (r RemoteASR) ClientConfigured(prefs RemoteASRPreferences) bool {
	return strings.TrimSpace(prefs.RemoteURL) != "" && r.ClientHasKey
}

// RecognitionReady reports whether dictation can start via either the local
// resident model or an enabled remote ASR endpoint.
func RecognitionReady(s *State) bool {
	if s == nil {
		return false
	}
	if s.Model.State == ModelReady {
		return true
	}
	return s.Preferences.RemoteASR.ClientEnabled && s.RemoteASR.ClientConfigured(s.Preferences.RemoteASR)
}
