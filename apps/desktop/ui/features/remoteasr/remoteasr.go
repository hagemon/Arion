// Package remoteasr presents recognition source selection (this device vs
// remote), the optional local model service with one-time ticket pairing and
// paired device management, and remote model pairing/configuration.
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

// State keeps transient form drafts and one-shot test/validation feedback for
// the remote recognition and local service controls.
type State struct {
	initialized    bool
	ClientURL      string
	ClientTicket   string
	ServerPort     string
	ShowTestResult bool
	PortError      string
	lastClientURL  string
	lastPort       int
	wasPaired      bool
}

// Reset clears form synchronization and one-shot status when leaving a view.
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
		s.PortError = ""
	}
	if paired && !s.wasPaired {
		s.ClientTicket = ""
		s.ShowTestResult = false
	}
	s.wasPaired = paired
}

// SourceCard lets the user choose whether recognition runs on this device or on
// a paired remote Arion server.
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

// ServerCard renders the optional local model service card and paired devices
// list shown under the local model when running on this device.
func ServerCard(c *ui.Context, store runtime.Store, tokens theme.Tokens, state *State) {
	state.syncFrom(store)
	messages := store.Copy()
	prefs := store.State.Preferences.RemoteASR
	st := store.State.RemoteASR
	enabled := prefs.ServerEnabled
	savedPort := prefs.ServerPort
	if savedPort <= 0 {
		savedPort = runtime.DefaultRemoteASRPort
	}
	prevPortInput := state.ServerPort
	port := parsePort(state.ServerPort)
	dirtyPort := strings.TrimSpace(state.ServerPort) != strconv.Itoa(savedPort)

	portErr := state.PortError
	if portErr == "" && isPortFailure(st.ServerFailure) {
		portErr = serverFailureText(messages, st.ServerFailure)
	}

	// Only report an error state when the server actually failed to start or run.
	// While starting up (enabled with no failure yet), show Running to avoid a
	// brief false error flash before net.Listen completes.
	hasServerError := st.ServerFailure != "" && !st.ServerRunning

	kit.Card(c.Key("remote-asr-server-card"), tokens).Children(func() {
		kit.TipRow(c, tokens, messages.Text(copy.RemoteASRServerEnable), messages.Text(copy.RemoteASRServerDetail), func() {
			if ui.Switch(c.Key("remote-asr-server-enable"), &enabled).Label(messages.Text(copy.RemoteASRServerEnable)).Changed() {
				state.PortError = ""
				applyPort := port
				if applyPort < 1 || applyPort > 65535 {
					applyPort = savedPort
				}
				store.Actions.ConfigureRemoteASRServer(enabled, applyPort)
			}
		})
		kit.Disclosure(c.Key("remote-asr-server-details"), enabled, func() {
			kit.Divider(c, tokens)
			kit.RowFrame(ui.Row(c)).Gap(16).AlignItems(ui.Center).Children(func() {
				ui.Column(c).Grow(1).Shrink(1).Gap(2).Children(func() {
					ui.Text(c, messages.Text(copy.RemoteASRServerPortLabel)).FontSize(theme.Body).FontWeight(500)
					if portErr != "" {
						ui.Text(c, portErr).FontSize(theme.Caption).TextColor(tokens.Danger)
					}
				})
				ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
					ui.TextInput(c.Key("remote-asr-server-port"), &state.ServerPort).
						Placeholder(messages.Text(copy.RemoteASRServerPortPlaceholder)).
						Label(messages.Text(copy.RemoteASRServerPortLabel)).Width(92)
					saveVariant := kit.Outline
					if dirtyPort {
						saveVariant = kit.Primary
					}
					if kit.Button(c.Key("remote-asr-server-save"), tokens, saveVariant, messages.Text(copy.RemoteASRServerApply), dirtyPort).Clicked() {
						if port < 1 || port > 65535 {
							state.PortError = messages.Text(copy.RemoteASRServerFailPort)
						} else {
							state.PortError = ""
							store.Actions.ConfigureRemoteASRServer(true, port)
						}
					}
				})
			})
			if state.ServerPort != prevPortInput {
				state.PortError = ""
			}

			kit.Divider(c, tokens)
			statusDetail := ""
			if hasServerError {
				if !isPortFailure(st.ServerFailure) {
					statusDetail = serverFailureText(messages, st.ServerFailure)
				}
			} else if st.ServerHostFingerprint != "" {
				statusDetail = messages.RemoteASRServerFingerprint(st.ServerHostFingerprint)
			}
			kit.Row(c, tokens, messages.Text(copy.RemoteASRServerStatusLabel), statusDetail, func() {
				if hasServerError {
					kit.Status(c, tokens, icons.TriangleAlert, tokens.Danger, messages.Text(copy.RemoteASRServerError))
				} else {
					kit.Status(c, tokens, icons.CircleCheck, tokens.Success, messages.Text(copy.RemoteASRServerRunning))
				}
			})

			kit.Divider(c, tokens)
			kit.Row(c, tokens, messages.Text(copy.RemoteASRServerPairTitle), "", func() {
				if kit.Button(c.Key("remote-asr-server-gen-ticket"), tokens, kit.Outline, messages.Text(copy.RemoteASRServerGenerateTicket), st.ServerRunning).Clicked() {
					store.Actions.CreateRemoteASRPairingTicket()
				}
			})
			if st.ServerTicketCode != "" {
				ui.Column(c.Key("remote-asr-ticket-panel")).Padding(0, 16, 14, 16).Gap(8).Children(func() {
					ui.Box(c).Radius(theme.RadiusControl).Background(tokens.Subtle).Padding(10, 12).Children(func() {
						ui.Text(c, st.ServerTicketCode).FontSize(theme.Caption).TextColor(tokens.Text).Selectable()
					})
					ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
						ui.Text(c, messages.Text(copy.RemoteASRServerTicketHint)).FontSize(theme.Caption).TextColor(tokens.Muted)
						ui.Spacer(c)
						if kit.Button(c.Key("remote-asr-ticket-cancel"), tokens, kit.Ghost, messages.Text(copy.RemoteASRServerCancelTicket), true).Clicked() {
							store.Actions.CancelRemoteASRPairingTicket()
						}
						if kit.Button(c.Key("remote-asr-ticket-copy"), tokens, kit.Primary, messages.Text(copy.RemoteASRServerCopyTicket), true).Clicked() {
							store.Actions.CopyText(st.ServerTicketCode)
						}
					})
				})
			}
		})
	})

	if enabled && st.ServerRunning && store.State.Model.State != runtime.ModelReady {
		kit.Notice(c.Key("remote-asr-server-model-warn"), tokens, tokens.Warning, messages.Text(copy.RemoteASRServerModelWarning), nil).Padding(0, 4)
	}

	if enabled {
		kit.Group(c, tokens, messages.Text(copy.RemoteASRServerDevicesTitle), func() {
			kit.Card(c.Key("remote-asr-devices-card"), tokens).Children(func() {
				if len(st.ServerDevices) == 0 {
					kit.Empty(c, tokens, messages.Text(copy.RemoteASRServerNoDevices))
					return
				}
				for i, dev := range st.ServerDevices {
					dev := dev
					if i > 0 {
						kit.Divider(c, tokens)
					}
					meta := messages.RemoteASRDeviceMeta(dev.Fingerprint, dev.PairedAt.Local().Format("2006-01-02 15:04"))
					kit.Row(c.Key("remote-asr-dev-"+dev.ID), tokens, dev.Name, meta, func() {
						if kit.Button(c.Key("remote-asr-revoke-"+dev.ID), tokens, kit.Ghost, messages.Text(copy.RemoteASRServerRevokeDevice), true).Clicked() {
							store.Actions.RevokeRemoteASRDevice(dev.ID)
						}
					})
				}
			})
		})
	}
}

// ClientConfig renders the remote model pairing and configuration card shown
// when running on a remote server. Compact omits the outer group heading and
// fallback footnote for onboarding.
func ClientConfig(c *ui.Context, store runtime.Store, tokens theme.Tokens, state *State, compact bool) {
	state.syncFrom(store)
	messages := store.Copy()
	prefs := store.State.Preferences.RemoteASR
	st := store.State.RemoteASR
	paired := st.ClientPaired(prefs)
	busy := st.ClientPairing || st.ClientTesting
	prevURL := state.ClientURL
	inputWidth := float32(236)
	if compact {
		inputWidth = 216
	}

	body := func() {
		kit.Card(c.Key("remote-asr-client-card"), tokens).Children(func() {
			peerDetail := ""
			if paired {
				if prefs.ServerName != "" && st.ClientServerFingerprint != "" {
					peerDetail = messages.RemoteASRServerPeer(prefs.ServerName, st.ClientServerFingerprint)
				} else if st.ClientServerFingerprint != "" {
					peerDetail = st.ClientServerFingerprint
				}
			}
			kit.Row(c, tokens, messages.Text(copy.RemoteASRURLLabel), peerDetail, func() {
				ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
					w := inputWidth
					dirtyAddr := paired && strings.TrimSpace(state.ClientURL) != prefs.RemoteURL
					if dirtyAddr {
						w -= 64
					}
					ui.TextInput(c.Key("remote-asr-client-url"), &state.ClientURL).
						Placeholder(messages.Text(copy.RemoteASRURLPlaceholder)).
						Label(messages.Text(copy.RemoteASRURLLabel)).Width(w)
					if dirtyAddr {
						if kit.Button(c.Key("remote-asr-client-save-addr"), tokens, kit.Outline, messages.Text(copy.RemoteASRSaveAddress), strings.TrimSpace(state.ClientURL) != "" && !busy).Clicked() {
							state.ShowTestResult = false
							store.Actions.UpdateRemoteASRAddress(state.ClientURL)
						}
					}
				})
			})
			if state.ClientURL != prevURL {
				state.ShowTestResult = false
			}

			kit.Divider(c, tokens)
			if !paired {
				kit.Row(c, tokens, messages.Text(copy.RemoteASRTicketLabel), "", func() {
					ui.TextInput(c.Key("remote-asr-client-ticket"), &state.ClientTicket).
						Placeholder(messages.Text(copy.RemoteASRTicketPlaceholder)).
						Label(messages.Text(copy.RemoteASRTicketLabel)).Width(inputWidth)
				})
				kit.Divider(c, tokens)
				kit.RowFrame(ui.Row(c)).Gap(8).AlignItems(ui.Center).Children(func() {
					if st.ClientPairing {
						ui.Spinner(c).Size(14, 14)
						ui.Text(c, messages.Text(copy.RemoteASRPairing)).FontSize(theme.Caption).TextColor(tokens.Muted)
					}
					ui.Spacer(c)
					canPair := strings.TrimSpace(state.ClientURL) != "" && strings.TrimSpace(state.ClientTicket) != "" && !busy
					if kit.Button(c.Key("remote-asr-client-pair"), tokens, kit.Primary, messages.Text(copy.RemoteASRPairAction), canPair).Clicked() {
						state.ShowTestResult = false
						store.Actions.PairRemoteASR(state.ClientURL, state.ClientTicket)
					}
				})
				return
			}

			kit.RowFrame(ui.Row(c)).Gap(8).AlignItems(ui.Center).Children(func() {
				pairedRowStatus(c, store, tokens, state)
				ui.Spacer(c)
				if kit.Button(c.Key("remote-asr-client-test"), tokens, kit.Primary, messages.Text(copy.RemoteASRTest), strings.TrimSpace(state.ClientURL) != "" && !busy).Clicked() {
					state.ShowTestResult = true
					store.Actions.TestRemoteASRClient(state.ClientURL)
				}
				if kit.Button(c.Key("remote-asr-client-unpair"), tokens, kit.Ghost, messages.Text(copy.RemoteASRUnpair), !busy).Clicked() {
					state.ClientURL = ""
					state.ClientTicket = ""
					state.ShowTestResult = false
					store.Actions.UnpairRemoteASR()
				}
			})
		})
		if !paired {
			pairNotice(c, store, tokens)
		}
		if !compact {
			ui.Text(c, messages.Text(copy.RemoteASRClientDetail)).FontSize(theme.Caption).TextColor(tokens.Muted).Margin(0, 4)
		}
	}

	if compact {
		ui.Column(c).Gap(theme.GapRelated).Children(body)
		return
	}
	kit.Group(c, tokens, messages.Text(copy.RemoteASRClientGroup), body)
}

func pairedRowStatus(c *ui.Context, store runtime.Store, tokens theme.Tokens, state *State) {
	messages := store.Copy()
	st := store.State.RemoteASR
	if st.ClientTesting {
		ui.Row(c.Key("remote-asr-testing")).Gap(6).AlignItems(ui.Center).Children(func() {
			ui.Spinner(c).Size(13, 13)
			ui.Text(c, messages.Text(copy.RemoteASRTesting)).FontSize(theme.Caption).TextColor(tokens.Muted).SingleLine()
		})
		return
	}
	if state.ShowTestResult {
		switch st.ClientStatus {
		case runtime.RemoteASRTestModelNotReady:
			kit.Status(c, tokens, icons.TriangleAlert, tokens.Warning, messages.Text(copy.RemoteASRTestModelNotReady))
			return
		case runtime.RemoteASRTestUnauthorized:
			kit.Status(c, tokens, icons.TriangleAlert, tokens.Danger, messages.Text(copy.RemoteASRTestUnauthorized))
			return
		case runtime.RemoteASRTestUnreachable:
			kit.Status(c, tokens, icons.TriangleAlert, tokens.Danger, messages.Text(copy.RemoteASRTestUnreachable))
			return
		case runtime.RemoteASRTestInvalidURL:
			kit.Status(c, tokens, icons.TriangleAlert, tokens.Danger, messages.Text(copy.RemoteASRTestInvalidURL))
			return
		case runtime.RemoteASRStoreFailed:
			kit.Status(c, tokens, icons.TriangleAlert, tokens.Danger, messages.Text(copy.RemoteASRFailStore))
			return
		}
	}
	kit.Status(c, tokens, icons.CircleCheck, tokens.Success, messages.Text(copy.RemoteASRPairedLabel))
}

func pairNotice(c *ui.Context, store runtime.Store, tokens theme.Tokens) {
	messages := store.Copy()
	st := store.State.RemoteASR
	if st.ClientPairing {
		return
	}
	switch st.ClientStatus {
	case runtime.RemoteASRPairInvalidTicket:
		kit.Notice(c.Key("remote-asr-client-notice"), tokens, tokens.Danger, messages.Text(copy.RemoteASRPairInvalidTicket), nil).Padding(0, 4)
	case runtime.RemoteASRPairRejected:
		kit.Notice(c.Key("remote-asr-client-notice"), tokens, tokens.Danger, messages.Text(copy.RemoteASRPairRejected), nil).Padding(0, 4)
	case runtime.RemoteASRTestUnreachable:
		kit.Notice(c.Key("remote-asr-client-notice"), tokens, tokens.Danger, messages.Text(copy.RemoteASRTestUnreachable), nil).Padding(0, 4)
	case runtime.RemoteASRTestInvalidURL:
		kit.Notice(c.Key("remote-asr-client-notice"), tokens, tokens.Danger, messages.Text(copy.RemoteASRTestInvalidURL), nil).Padding(0, 4)
	case runtime.RemoteASRStoreFailed:
		kit.Notice(c.Key("remote-asr-client-notice"), tokens, tokens.Danger, messages.Text(copy.RemoteASRFailStore), nil).Padding(0, 4)
	}
}

func isPortFailure(failure string) bool {
	switch failure {
	case runtime.RemoteASRServerFailPort, runtime.RemoteASRServerFailPortInUse, runtime.RemoteASRServerFailListen:
		return true
	default:
		return false
	}
}

func serverFailureText(messages copy.Catalog, failure string) string {
	switch failure {
	case runtime.RemoteASRServerFailPort:
		return messages.Text(copy.RemoteASRServerFailPort)
	case runtime.RemoteASRServerFailPortInUse:
		return messages.Text(copy.RemoteASRServerFailPortInUse)
	case runtime.RemoteASRServerFailIdentity:
		return messages.Text(copy.RemoteASRServerFailIdentity)
	case runtime.RemoteASRServerFailListen:
		return messages.Text(copy.RemoteASRServerFailListen)
	case runtime.RemoteASRStoreFailed:
		return messages.Text(copy.RemoteASRFailStore)
	default:
		return ""
	}
}

func parsePort(raw string) int {
	p, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0
	}
	return p
}
