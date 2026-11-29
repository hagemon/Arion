// Package remoteasr presents recognition source selection (local vs remote),
// the local model's optional service toggle with one-time ticket pairing and
// paired device management, and remote model pairing/configuration inside
// Settings › Speech & Polish › Recognition model.
package remoteasr

import (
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
	ClientTicket  string
	ServerPort    string
	lastClientURL string
	lastPort      int
	wasPaired     bool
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
	paired := st.ClientPaired(prefs)
	if !s.initialized {
		s.initialized = true
		s.ClientURL = prefs.RemoteURL
		s.ServerPort = strconv.Itoa(port)
		s.lastClientURL = prefs.RemoteURL
		s.lastPort = port
		s.wasPaired = paired
		return
	}
	if prefs.RemoteURL != s.lastClientURL {
		s.ClientURL = prefs.RemoteURL
		s.lastClientURL = prefs.RemoteURL
	}
	if port != s.lastPort {
		s.ServerPort = strconv.Itoa(port)
		s.lastPort = port
	}
	if paired && !s.wasPaired {
		s.ClientTicket = ""
	}
	s.wasPaired = paired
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
				store.Actions.SetRemoteASRClientEnabled(selected == 1)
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
	connectHint := messages.RemoteASRServerConnectHint(displayPort)
	if st.ServerHostFingerprint != "" {
		connectHint = messages.RemoteASRServerConnectHostID(displayPort, st.ServerHostFingerprint)
	}

	kit.Card(c.Key("remote-asr-server-card"), tokens).Children(func() {
		kit.TipRow(c, tokens, messages.Text(copy.RemoteASRServerEnable), messages.Text(copy.RemoteASRServerDetail), func() {
			if ui.Switch(c.Key("remote-asr-server-enable"), &enabled).Label(messages.Text(copy.RemoteASRServerEnable)).Changed() {
				store.Actions.ConfigureRemoteASRServer(enabled, displayPort)
			}
		})
		kit.Disclosure(c.Key("remote-asr-server-details"), enabled, func() {
			kit.Divider(c, tokens)
			ui.Column(c).Padding(14, 16).Gap(10).Children(func() {
				ui.Row(c).Gap(8).AlignItems(ui.End).Children(func() {
					ui.Column(c).Gap(4).Children(func() {
						ui.Text(c, messages.Text(copy.RemoteASRServerPortLabel)).FontSize(theme.Caption).TextColor(tokens.Muted)
						ui.TextInput(c.Key("remote-asr-server-port"), &state.ServerPort).
							Placeholder(messages.Text(copy.RemoteASRServerPortPlaceholder)).
							Label(messages.Text(copy.RemoteASRServerPortLabel)).Width(110)
					})
					if kit.Button(c.Key("remote-asr-server-save"), tokens, kit.Primary, messages.Text(copy.RemoteASRServerApply), true).Clicked() {
						store.Actions.ConfigureRemoteASRServer(prefs.ServerEnabled, port)
					}
					ui.Spacer(c)
					if st.ServerRunning {
						kit.Status(c, tokens, icons.Check, tokens.AccentInk, messages.Text(copy.RemoteASRServerRunning))
					} else {
						kit.Status(c, tokens, icons.Power, tokens.Muted, messages.Text(copy.RemoteASRServerStopped))
					}
				})
				ui.Text(c, connectHint).FontSize(theme.Caption).TextColor(tokens.Muted)
				serverFeedback(c, store, tokens)
			})
			kit.Divider(c, tokens)
			ui.Column(c).Padding(12, 16).Gap(8).Children(func() {
				ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
					ui.Text(c, messages.Text(copy.RemoteASRServerPairTitle)).FontSize(theme.Body).TextColor(tokens.Text)
					ui.Spacer(c)
					if kit.Button(c.Key("remote-asr-server-gen-ticket"), tokens, kit.Outline, messages.Text(copy.RemoteASRServerGenerateTicket), st.ServerRunning).Clicked() {
						store.Actions.CreateRemoteASRPairingTicket()
					}
				})
				if st.ServerTicketCode != "" {
					ui.Row(c.Key("remote-asr-ticket-row")).Gap(8).AlignItems(ui.Center).Children(func() {
						ui.Text(c, st.ServerTicketCode).FontSize(theme.Caption).TextColor(tokens.Text).Selectable().Grow(1).Shrink(1)
						if kit.Button(c.Key("remote-asr-ticket-copy"), tokens, kit.Primary, messages.Text(copy.RemoteASRServerCopyTicket), true).Clicked() {
							store.Actions.CopyText(st.ServerTicketCode)
						}
						if kit.Button(c.Key("remote-asr-ticket-cancel"), tokens, kit.Ghost, messages.Text(copy.RemoteASRServerCancelTicket), true).Clicked() {
							store.Actions.CancelRemoteASRPairingTicket()
						}
					})
					ui.Text(c, messages.Text(copy.RemoteASRServerTicketHint)).FontSize(theme.Caption).TextColor(tokens.Muted)
				}
			})
			kit.Divider(c, tokens)
			ui.Column(c).Padding(12, 16).Gap(8).Children(func() {
				ui.Text(c, messages.Text(copy.RemoteASRServerDevicesTitle)).FontSize(theme.Caption).TextColor(tokens.Muted)
				if len(st.ServerDevices) == 0 {
					ui.Text(c, messages.Text(copy.RemoteASRServerNoDevices)).FontSize(theme.Caption).TextColor(tokens.Muted)
				} else {
					for _, dev := range st.ServerDevices {
						dev := dev
						meta := messages.RemoteASRDeviceMeta(dev.Fingerprint, dev.PairedAt.Local().Format("2006-01-02 15:04"))
						ui.Row(c.Key("remote-asr-dev-"+dev.ID)).Gap(8).AlignItems(ui.Center).Children(func() {
							ui.Column(c).Gap(2).Grow(1).Shrink(1).Children(func() {
								ui.Text(c, dev.Name).FontSize(theme.Body).TextColor(tokens.Text)
								ui.Text(c, meta).FontSize(theme.Caption).TextColor(tokens.Muted)
							})
							if kit.Button(c.Key("remote-asr-revoke-"+dev.ID), tokens, kit.Ghost, messages.Text(copy.RemoteASRServerRevokeDevice), true).Clicked() {
								store.Actions.RevokeRemoteASRDevice(dev.ID)
							}
						})
					}
				}
			})
		})
	})
}

// ClientConfig renders the remote model pairing and configuration card shown
// when remote recognition is selected.
func ClientConfig(c *ui.Context, store runtime.Store, tokens theme.Tokens, state *State) {
	state.syncFrom(store)
	messages := store.Copy()
	prefs := store.State.Preferences.RemoteASR
	st := store.State.RemoteASR
	paired := st.ClientPaired(prefs)
	busy := st.ClientPairing || st.ClientTesting
	urlTrimmed := strings.TrimSpace(state.ClientURL)
	ticketTrimmed := strings.TrimSpace(state.ClientTicket)

	kit.Group(c, tokens, messages.Text(copy.RemoteASRClientGroup), func() {
		kit.Card(c.Key("remote-asr-client-card"), tokens).Children(func() {
			ui.Column(c).Padding(14, 16).Gap(10).Children(func() {
				ui.Column(c).Gap(4).Children(func() {
					ui.Text(c, messages.Text(copy.RemoteASRURLLabel)).FontSize(theme.Caption).TextColor(tokens.Muted)
					ui.TextInput(c.Key("remote-asr-client-url"), &state.ClientURL).
						Placeholder(messages.Text(copy.RemoteASRURLPlaceholder)).
						Label(messages.Text(copy.RemoteASRURLLabel))
				})
				if !paired {
					ui.Column(c).Gap(4).Children(func() {
						ui.Text(c, messages.Text(copy.RemoteASRTicketLabel)).FontSize(theme.Caption).TextColor(tokens.Muted)
						ui.TextInput(c.Key("remote-asr-client-ticket"), &state.ClientTicket).
							Placeholder(messages.Text(copy.RemoteASRTicketPlaceholder)).
							Label(messages.Text(copy.RemoteASRTicketLabel))
					})
					ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
						canPair := urlTrimmed != "" && ticketTrimmed != "" && !busy
						if kit.Button(c.Key("remote-asr-client-pair"), tokens, kit.Primary, messages.Text(copy.RemoteASRPairAction), canPair).Clicked() {
							store.Actions.PairRemoteASR(state.ClientURL, state.ClientTicket)
						}
					})
				} else {
					pairedText := messages.RemoteASRPairedFingerprint(st.ClientServerFingerprint)
					if prefs.ServerName != "" {
						pairedText = messages.RemoteASRPairedServer(prefs.ServerName, st.ClientServerFingerprint)
					}
					kit.Status(c, tokens, icons.Check, tokens.AccentInk, pairedText)
					ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
						if urlTrimmed != prefs.RemoteURL {
							if kit.Button(c.Key("remote-asr-client-save-addr"), tokens, kit.Primary, messages.Text(copy.RemoteASRSaveAddress), urlTrimmed != "" && !busy).Clicked() {
								store.Actions.UpdateRemoteASRAddress(state.ClientURL)
							}
						}
						if kit.Button(c.Key("remote-asr-client-test"), tokens, kit.Outline, messages.Text(copy.RemoteASRTest), urlTrimmed != "" && !busy).Clicked() {
							store.Actions.TestRemoteASRClient(state.ClientURL)
						}
						ui.Spacer(c)
						if kit.Button(c.Key("remote-asr-client-unpair"), tokens, kit.Ghost, messages.Text(copy.RemoteASRUnpair), !busy).Clicked() {
							state.ClientURL = ""
							state.ClientTicket = ""
							store.Actions.UnpairRemoteASR()
						}
					})
				}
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
	if st.ClientPairing {
		ui.Row(c.Key("remote-asr-pairing")).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Spinner(c).Size(14, 14)
			ui.Text(c, messages.Text(copy.RemoteASRPairing)).FontSize(theme.Caption).TextColor(tokens.Muted)
		})
		return
	}
	if st.ClientTesting {
		ui.Row(c.Key("remote-asr-testing")).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Spinner(c).Size(14, 14)
			ui.Text(c, messages.Text(copy.RemoteASRTesting)).FontSize(theme.Caption).TextColor(tokens.Muted)
		})
		return
	}
	switch st.ClientStatus {
	case runtime.RemoteASRPairedOK:
		kit.Status(c, tokens, icons.Check, tokens.AccentInk, messages.Text(copy.RemoteASRPairedOK))
		return
	case runtime.RemoteASRTestOK:
		kit.Status(c, tokens, icons.Check, tokens.AccentInk, messages.Text(copy.RemoteASRTestOK))
		return
	case runtime.RemoteASRTestModelNotReady:
		kit.Notice(c.Key("remote-asr-client-notice"), tokens, tokens.Warning, messages.Text(copy.RemoteASRTestModelNotReady), nil)
		return
	case runtime.RemoteASRPairInvalidTicket:
		kit.Notice(c.Key("remote-asr-client-notice"), tokens, tokens.Danger, messages.Text(copy.RemoteASRPairInvalidTicket), nil)
		return
	case runtime.RemoteASRPairRejected:
		kit.Notice(c.Key("remote-asr-client-notice"), tokens, tokens.Danger, messages.Text(copy.RemoteASRPairRejected), nil)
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
	if prefs.ClientEnabled && !st.ClientPaired(prefs) {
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
	case runtime.RemoteASRServerFailIdentity:
		kit.Notice(c.Key("remote-asr-server-fail"), tokens, tokens.Danger, messages.Text(copy.RemoteASRServerFailIdentity), nil)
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
