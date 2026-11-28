// Package remoteasr presents recognition source selection (local vs remote),
// the local model's optional service toggle, and remote model configuration
// inside Settings › Speech & Polish › Recognition model.
package remoteasr

import (
	"fmt"
	"strconv"
	"strings"

	"arion.local/desktop/ui/shared/copy"
	"arion.local/desktop/ui/shared/icons"
	"arion.local/desktop/ui/shared/kit"
	"arion.local/desktop/ui/shared/runtime"
	"arion.local/desktop/ui/shared/theme"
	"github.com/egoist/mygo/ui"
)

// State keeps form drafts for the recognition model page's remote/server cards.
type State struct {
	initialized   bool
	ClientURL     string
	ClientKey     string
	ServerPort    string
	ServerKey     string
	lastServerKey string
	lastClientURL string
	lastPort      int
}

// Reset clears form synchronization so the next visit reloads from runtime state.
func (s *State) Reset() {
	*s = State{}
}

func (s *State) syncFrom(store runtime.Store) {
	prefs := store.State.Preferences.RemoteASR
	st := store.State.RemoteASR
	port := prefs.ServerPort
	if port <= 0 {
		port = runtime.DefaultRemoteASRPort
	}
	if !s.initialized {
		s.initialized = true
		s.ClientURL = prefs.RemoteURL
		s.ServerPort = strconv.Itoa(port)
		s.ServerKey = st.ServerKey
		s.lastClientURL = prefs.RemoteURL
		s.lastPort = port
		s.lastServerKey = st.ServerKey
		return
	}
	if st.ServerKey != s.lastServerKey {
		s.ServerKey = st.ServerKey
		s.lastServerKey = st.ServerKey
	}
	if prefs.RemoteURL != s.lastClientURL {
		s.ClientURL = prefs.RemoteURL
		s.lastClientURL = prefs.RemoteURL
	}
	if port != s.lastPort {
		s.ServerPort = strconv.Itoa(port)
		s.lastPort = port
	}
}

// SourceCard lets the user switch between the local recognition model and a
// remote recognition model.
func SourceCard(c *ui.Context, store runtime.Store, tokens theme.Tokens) {
	messages := store.Copy()
	prefs := store.State.Preferences.RemoteASR
	selected := 0
	if prefs.ClientEnabled {
		selected = 1
	}
	kit.Card(c, tokens).Children(func() {
		kit.Row(c, tokens, messages.Text(copy.RemoteASRSourceLabel), "", func() {
			if ui.Segmented(c.Key("recognition-source"), &selected,
				messages.Text(copy.RemoteASRSourceLocal),
				messages.Text(copy.RemoteASRSourceRemote),
			).Label(messages.Text(copy.RemoteASRSourceLabel)).Changed() {
				store.Actions.SaveRemoteASRClient(selected == 1, prefs.RemoteURL, "")
			}
		})
	})
}

// ServerCard renders the optional local model service card shown under the
// local model when local recognition is selected.
func ServerCard(c *ui.Context, store runtime.Store, tokens theme.Tokens, state *State) {
	state.syncFrom(store)
	messages := store.Copy()
	prefs := store.State.Preferences.RemoteASR
	st := store.State.RemoteASR
	enabled := prefs.ServerEnabled
	port := parsePort(state.ServerPort)
	displayPort := port
	if displayPort < 1 || displayPort > 65535 {
		displayPort = prefs.ServerPort
		if displayPort <= 0 {
			displayPort = runtime.DefaultRemoteASRPort
		}
	}
	serviceURL := fmt.Sprintf("http(s)://your-ip-or-domain:%d/v1/asr/transcribe", displayPort)

	kit.Card(c.Key("remote-asr-server-card"), tokens).Children(func() {
		kit.TipRow(c, tokens, messages.Text(copy.RemoteASRServerEnable), messages.Text(copy.RemoteASRServerDetail), func() {
			if ui.Switch(c.Key("remote-asr-server-enable"), &enabled).Label(messages.Text(copy.RemoteASRServerEnable)).Changed() {
				store.Actions.ConfigureRemoteASRServer(enabled, displayPort, state.ServerKey)
			}
		})
		kit.Disclosure(c.Key("remote-asr-server-details"), enabled, func() {
			kit.Divider(c, tokens)
			ui.Column(c).Padding(14, 16).Gap(10).Children(func() {
				ui.Row(c).Gap(12).AlignItems(ui.Center).Children(func() {
					ui.Column(c).Gap(4).Children(func() {
						ui.Text(c, messages.Text(copy.RemoteASRServerPortLabel)).FontSize(theme.Caption).TextColor(tokens.Muted)
						ui.TextInput(c.Key("remote-asr-server-port"), &state.ServerPort).
							Placeholder(messages.Text(copy.RemoteASRServerPortPlaceholder)).
							Label(messages.Text(copy.RemoteASRServerPortLabel)).Width(120)
					})
					ui.Spacer(c)
					if st.ServerRunning {
						kit.Status(c, tokens, icons.Check, tokens.AccentInk, messages.Text(copy.RemoteASRServerRunning))
					} else {
						kit.Status(c, tokens, icons.Power, tokens.Muted, messages.Text(copy.RemoteASRServerStopped))
					}
				})
				ui.Column(c).Gap(4).Children(func() {
					ui.Text(c, messages.Text(copy.RemoteASRServerKeyLabel)).FontSize(theme.Caption).TextColor(tokens.Muted)
					ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
						ui.TextInput(c.Key("remote-asr-server-key"), &state.ServerKey).
							Placeholder(messages.Text(copy.RemoteASRServerKeyPlaceholder)).
							Label(messages.Text(copy.RemoteASRServerKeyLabel)).Grow(1).Shrink(1)
						if kit.Button(c.Key("remote-asr-server-gen"), tokens, kit.Outline, messages.Text(copy.RemoteASRGenerateKey), true).Clicked() {
							store.Actions.GenerateRemoteASRServerKey()
						}
						if kit.Button(c.Key("remote-asr-server-copy-key"), tokens, kit.Outline, messages.Text(copy.RemoteASRCopyKey), strings.TrimSpace(state.ServerKey) != "").Clicked() {
							store.Actions.CopyText(strings.TrimSpace(state.ServerKey))
						}
					})
				})
				ui.Column(c).Gap(4).Children(func() {
					ui.Text(c, messages.Text(copy.RemoteASRServerURLLabel)).FontSize(theme.Caption).TextColor(tokens.Muted)
					ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
						ui.Text(c, serviceURL).FontSize(theme.Body).TextColor(tokens.Text).Selectable().Grow(1).Shrink(1)
						if kit.Button(c.Key("remote-asr-server-copy-url"), tokens, kit.Outline, messages.Text(copy.RemoteASRCopyURL), true).Clicked() {
							store.Actions.CopyText(serviceURL)
						}
					})
				})
				ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
					if kit.Button(c.Key("remote-asr-server-save"), tokens, kit.Primary, messages.Text(copy.RemoteASRServerApply), true).Clicked() {
						store.Actions.ConfigureRemoteASRServer(prefs.ServerEnabled, port, state.ServerKey)
					}
				})
				serverFeedback(c, store, tokens)
			})
		})
	})
}

// ClientConfig renders the remote model configuration card shown when remote
// recognition is selected.
func ClientConfig(c *ui.Context, store runtime.Store, tokens theme.Tokens, state *State) {
	state.syncFrom(store)
	messages := store.Copy()
	prefs := store.State.Preferences.RemoteASR
	st := store.State.RemoteASR
	urlTrimmed := strings.TrimSpace(state.ClientURL)
	keyTrimmed := strings.TrimSpace(state.ClientKey)
	hasEffectiveKey := keyTrimmed != "" || st.ClientHasKey
	canSave := urlTrimmed != "" && hasEffectiveKey && !st.ClientTesting
	canTest := urlTrimmed != "" && hasEffectiveKey && !st.ClientTesting

	kit.Group(c, tokens, messages.Text(copy.RemoteASRClientGroup), func() {
		kit.Card(c.Key("remote-asr-client-card"), tokens).Children(func() {
			ui.Column(c).Padding(14, 16).Gap(10).Children(func() {
				ui.Column(c).Gap(4).Children(func() {
					ui.Text(c, messages.Text(copy.RemoteASRURLLabel)).FontSize(theme.Caption).TextColor(tokens.Muted)
					ui.TextInput(c.Key("remote-asr-client-url"), &state.ClientURL).
						Placeholder(messages.Text(copy.RemoteASRURLPlaceholder)).
						Label(messages.Text(copy.RemoteASRURLLabel))
				})
				keyPlaceholder := messages.Text(copy.RemoteASRKeyPlaceholder)
				if st.ClientHasKey {
					keyPlaceholder = messages.Text(copy.RemoteASRKeySavedPlaceholder)
				}
				ui.Column(c).Gap(4).Children(func() {
					ui.Text(c, messages.Text(copy.RemoteASRKeyLabel)).FontSize(theme.Caption).TextColor(tokens.Muted)
					ui.TextInput(c.Key("remote-asr-client-key"), &state.ClientKey).Password().
						Placeholder(keyPlaceholder).
						Label(messages.Text(copy.RemoteASRKeyLabel))
				})
				ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
					if kit.Button(c.Key("remote-asr-client-save"), tokens, kit.Primary, messages.Text(copy.RemoteASRSave), canSave).Clicked() {
						store.Actions.SaveRemoteASRClient(true, state.ClientURL, state.ClientKey)
						state.ClientKey = ""
					}
					if kit.Button(c.Key("remote-asr-client-test"), tokens, kit.Outline, messages.Text(copy.RemoteASRTest), canTest).Clicked() {
						store.Actions.TestRemoteASRClient(state.ClientURL, state.ClientKey)
					}
					if st.ClientHasKey || prefs.RemoteURL != "" {
						ui.Spacer(c)
						if kit.Button(c.Key("remote-asr-client-clear"), tokens, kit.Ghost, messages.Text(copy.RemoteASRClear), !st.ClientTesting).Clicked() {
							state.ClientURL = ""
							state.ClientKey = ""
							store.Actions.ClearRemoteASRClient()
						}
					}
				})
				clientFeedback(c, store, tokens)
				ui.Text(c, messages.Text(copy.RemoteASRClientDetail)).FontSize(theme.Caption).TextColor(tokens.Muted)
			})
		})
	})
}

func clientFeedback(c *ui.Context, store runtime.Store, tokens theme.Tokens) {
	messages := store.Copy()
	prefs := store.State.Preferences.RemoteASR
	st := store.State.RemoteASR
	if st.ClientTesting {
		ui.Row(c.Key("remote-asr-testing")).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Spinner(c).Size(14, 14)
			ui.Text(c, messages.Text(copy.RemoteASRTesting)).FontSize(theme.Caption).TextColor(tokens.Muted)
		})
		return
	}
	switch st.ClientStatus {
	case runtime.RemoteASRTestOK:
		kit.Status(c, tokens, icons.Check, tokens.AccentInk, messages.Text(copy.RemoteASRTestOK))
		return
	case runtime.RemoteASRTestModelNotReady:
		kit.Notice(c.Key("remote-asr-client-notice"), tokens, tokens.Warning, messages.Text(copy.RemoteASRTestModelNotReady), nil)
		return
	case runtime.RemoteASRTestUnauthorized:
		kit.Notice(c.Key("remote-asr-client-notice"), tokens, tokens.Danger, messages.Text(copy.RemoteASRTestUnauthorized), nil)
		return
	case runtime.RemoteASRTestUnreachable:
		kit.Notice(c.Key("remote-asr-client-notice"), tokens, tokens.Danger, messages.Text(copy.RemoteASRTestUnreachable), nil)
		return
	case runtime.RemoteASRTestInvalidURL:
		kit.Notice(c.Key("remote-asr-client-notice"), tokens, tokens.Danger, messages.Text(copy.RemoteASRTestInvalidURL), nil)
		return
	case runtime.RemoteASRStoreFailed:
		kit.Notice(c.Key("remote-asr-client-notice"), tokens, tokens.Danger, messages.Text(copy.RemoteASRFailStore), nil)
		return
	}
	if prefs.ClientEnabled && !st.ClientConfigured(prefs) {
		kit.Notice(c.Key("remote-asr-client-incomplete"), tokens, tokens.Warning, messages.Text(copy.RemoteASRClientNotConfigured), nil)
	}
}

func parsePort(raw string) int {
	p, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0
	}
	return p
}

func serverFeedback(c *ui.Context, store runtime.Store, tokens theme.Tokens) {
	messages := store.Copy()
	st := store.State.RemoteASR
	switch st.ServerFailure {
	case runtime.RemoteASRServerFailPort:
		kit.Notice(c.Key("remote-asr-server-fail"), tokens, tokens.Danger, messages.Text(copy.RemoteASRServerFailPort), nil)
		return
	case runtime.RemoteASRServerFailPortInUse:
		kit.Notice(c.Key("remote-asr-server-fail"), tokens, tokens.Danger, messages.Text(copy.RemoteASRServerFailPortInUse), nil)
		return
	case runtime.RemoteASRServerFailSecret:
		kit.Notice(c.Key("remote-asr-server-fail"), tokens, tokens.Danger, messages.Text(copy.RemoteASRServerFailSecret), nil)
		return
	case runtime.RemoteASRServerFailListen:
		kit.Notice(c.Key("remote-asr-server-fail"), tokens, tokens.Danger, messages.Text(copy.RemoteASRServerFailListen), nil)
		return
	case runtime.RemoteASRStoreFailed:
		kit.Notice(c.Key("remote-asr-server-fail"), tokens, tokens.Danger, messages.Text(copy.RemoteASRFailStore), nil)
		return
	}
	if st.ServerRunning && store.State.Model.State != runtime.ModelReady {
		kit.Notice(c.Key("remote-asr-server-model-warn"), tokens, tokens.Warning, messages.Text(copy.RemoteASRServerModelWarning), nil)
	}
}
