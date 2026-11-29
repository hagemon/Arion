package bootstrap

import (
	"context"
	"errors"
	"strings"
	"time"

	"arion.local/core/application"
	"arion.local/desktop/infrastructure/keystore"
	"arion.local/desktop/infrastructure/remoteasr"
	"arion.local/desktop/internal/account"
	arion "arion.local/desktop/ui/shared/runtime"
	"github.com/egoist/mygo"
)

// keystoreIdentityStore backs remoteasr.IdentityStore with the OS credential store
// so private keys stay in Keychain/Credential Manager while keeping the protocol
// core decoupled from desktop storage.
type keystoreIdentityStore struct {
	catalog keystore.Catalog
}

func (s keystoreIdentityStore) accountFor(role string) string {
	switch role {
	case "server":
		return keystore.RemoteASRServerIdentityAccount
	default:
		return keystore.RemoteASRClientIdentityAccount
	}
}

func (s keystoreIdentityStore) LoadIdentity(role string) (*remoteasr.Identity, error) {
	raw, err := s.catalog.Get(s.accountFor(role))
	if errors.Is(err, account.ErrNotFound) {
		return nil, remoteasr.ErrIdentityNotFound
	}
	if err != nil {
		return nil, err
	}
	return remoteasr.ParseIdentity(raw)
}

func (s keystoreIdentityStore) SaveIdentity(role string, id *remoteasr.Identity) error {
	return s.catalog.Put(s.accountFor(role), id.Encode())
}

func (s keystoreIdentityStore) DeleteIdentity(role string) error {
	err := s.catalog.Delete(s.accountFor(role))
	if errors.Is(err, account.ErrNotFound) {
		return nil
	}
	return err
}

func (a *App) remoteASRIdentities() remoteasr.IdentityStore {
	return keystoreIdentityStore{catalog: keystore.Catalog{Service: desktopProfile(mygo.IsDev())}}
}

func (a *App) ensureRemoteASRIdentity(role string) (*remoteasr.Identity, error) {
	store := a.remoteASRIdentities()
	id, err := store.LoadIdentity(role)
	if err == nil && id != nil {
		return id, nil
	}
	if err != nil && !errors.Is(err, remoteasr.ErrIdentityNotFound) {
		return nil, err
	}
	id, err = remoteasr.GenerateIdentity()
	if err != nil {
		return nil, err
	}
	if err := store.SaveIdentity(role, id); err != nil {
		return nil, err
	}
	return id, nil
}

func (a *App) loadRemoteASR() {
	prefs := a.preferences().RemoteASR
	store := a.remoteASRIdentities()

	clientID, clientErr := store.LoadIdentity("client")
	if errors.Is(clientErr, remoteasr.ErrIdentityNotFound) {
		clientID = nil
		clientErr = nil
	}
	serverID, serverErr := store.LoadIdentity("server")
	if errors.Is(serverErr, remoteasr.ErrIdentityNotFound) {
		serverID = nil
		serverErr = nil
	}
	if prefs.ServerEnabled && serverErr == nil && serverID == nil {
		serverID, serverErr = a.ensureRemoteASRIdentity("server")
	}

	if clientErr == nil {
		_ = a.remoteASRRouter.Configure(prefs.ClientEnabled, prefs.RemoteURL, clientID, prefs.ServerPubKey)
	}
	if serverErr == nil {
		_ = a.remoteASRServer.Configure(prefs.ServerEnabled, prefs.ServerPort, serverID)
	}

	srvStatus := a.remoteASRServer.Status()
	fp := remoteasr.FingerprintFromPublicKeyBase64(prefs.ServerPubKey)
	devName := remoteasr.DefaultDeviceName()
	a.post(func() {
		a.state.RemoteASR.ClientHasIdentity = clientID != nil
		a.state.RemoteASR.ClientDeviceName = devName
		a.state.RemoteASR.ClientServerFingerprint = fp
		a.applyRemoteASRServerStatus(srvStatus)
		a.clearUnavailableModelFailure()
		a.updateTray()
	})
}

func (a *App) applyRemoteASRServerStatus(s remoteasr.ServerStatus) {
	devices := make([]arion.RemoteASRDevice, 0, len(s.Devices))
	for _, d := range s.Devices {
		devices = append(devices, arion.RemoteASRDevice{
			ID:          d.ID,
			Name:        d.Name,
			Fingerprint: d.Fingerprint,
			PairedAt:    d.PairedAt,
			LastSeenAt:  d.LastSeenAt,
		})
	}
	a.state.RemoteASR.ServerRunning = s.Running
	a.state.RemoteASR.ServerPort = s.Port
	a.state.RemoteASR.ServerHostFingerprint = s.HostFingerprint
	a.state.RemoteASR.ServerTicketCode = s.ActiveTicketCode
	a.state.RemoteASR.ServerTicketExpiresAt = s.ActiveTicketExpiresAt
	a.state.RemoteASR.ServerDevices = devices
	a.state.RemoteASR.ServerFailure = string(s.Failure)
}

func (x actions) SetRemoteASRClientEnabled(enabled bool) {
	a := x.a
	x.UpdatePreferences(func(p *application.Preferences) {
		p.RemoteASR.ClientEnabled = enabled
	})
	a.state.RemoteASR.ClientStatus = ""
	a.invalidate()
	go func() {
		prefs := a.preferences().RemoteASR
		clientID, err := a.remoteASRIdentities().LoadIdentity("client")
		if err != nil {
			clientID = nil
		}
		_ = a.remoteASRRouter.Configure(enabled, prefs.RemoteURL, clientID, prefs.ServerPubKey)
		a.post(func() {
			a.state.RemoteASR.ClientHasIdentity = clientID != nil
			a.clearUnavailableModelFailure()
			a.updateTray()
		})
	}()
}

func (x actions) PairRemoteASR(rawURL, ticket string) {
	a := x.a
	urlTrimmed := strings.TrimSpace(rawURL)
	ticketTrimmed := strings.TrimSpace(ticket)
	a.state.RemoteASR.ClientPairing = true
	a.state.RemoteASR.ClientStatus = ""
	a.invalidate()
	go func() {
		clientID, err := a.ensureRemoteASRIdentity("client")
		if err != nil {
			a.post(func() {
				a.state.RemoteASR.ClientPairing = false
				a.state.RemoteASR.ClientStatus = arion.RemoteASRStoreFailed
			})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		res, err := remoteasr.Pair(ctx, urlTrimmed, ticketTrimmed, clientID, remoteasr.DefaultDeviceName())
		cancel()
		if err != nil {
			status := arion.RemoteASRTestUnreachable
			switch {
			case errors.Is(err, remoteasr.ErrInvalidURL):
				status = arion.RemoteASRTestInvalidURL
			case errors.Is(err, remoteasr.ErrInvalidTicket):
				status = arion.RemoteASRPairInvalidTicket
			case errors.Is(err, remoteasr.ErrPairRejected):
				status = arion.RemoteASRPairRejected
			}
			a.post(func() {
				a.state.RemoteASR.ClientPairing = false
				a.state.RemoteASR.ClientHasIdentity = true
				a.state.RemoteASR.ClientStatus = status
			})
			return
		}
		_ = a.remoteASRRouter.Configure(true, res.BaseURL, clientID, res.ServerPubKey)
		a.post(func() {
			x.UpdatePreferences(func(p *application.Preferences) {
				p.RemoteASR.ClientEnabled = true
				p.RemoteASR.RemoteURL = res.BaseURL
				p.RemoteASR.ServerPubKey = res.ServerPubKey
				p.RemoteASR.ServerName = res.ServerName
			})
			a.state.RemoteASR.ClientPairing = false
			a.state.RemoteASR.ClientHasIdentity = true
			a.state.RemoteASR.ClientServerFingerprint = res.ServerFingerprint
			a.state.RemoteASR.ClientStatus = arion.RemoteASRPairedOK
			a.clearUnavailableModelFailure()
			a.updateTray()
		})
	}()
}

func (x actions) UpdateRemoteASRAddress(rawURL string) {
	a := x.a
	baseURL, _, _, _, _, _, err := remoteasr.NormalizeEndpoint(rawURL)
	if err != nil {
		a.state.RemoteASR.ClientStatus = arion.RemoteASRTestInvalidURL
		a.invalidate()
		return
	}
	x.UpdatePreferences(func(p *application.Preferences) {
		p.RemoteASR.RemoteURL = baseURL
	})
	a.state.RemoteASR.ClientStatus = ""
	a.invalidate()
	go func() {
		prefs := a.preferences().RemoteASR
		clientID, err := a.remoteASRIdentities().LoadIdentity("client")
		if err != nil {
			clientID = nil
		}
		_ = a.remoteASRRouter.Configure(prefs.ClientEnabled, baseURL, clientID, prefs.ServerPubKey)
		a.post(func() {
			a.state.RemoteASR.ClientHasIdentity = clientID != nil
			a.clearUnavailableModelFailure()
			a.updateTray()
		})
	}()
}

func (x actions) UnpairRemoteASR() {
	a := x.a
	x.UpdatePreferences(func(p *application.Preferences) {
		p.RemoteASR.RemoteURL = ""
		p.RemoteASR.ServerPubKey = ""
		p.RemoteASR.ServerName = ""
	})
	a.state.RemoteASR.ClientServerFingerprint = ""
	a.state.RemoteASR.ClientStatus = ""
	a.invalidate()
	go func() {
		_ = a.remoteASRRouter.Configure(false, "", nil, "")
		a.post(func() {
			a.state.RemoteASR.ClientServerFingerprint = ""
			a.state.RemoteASR.ClientStatus = ""
			a.updateTray()
		})
	}()
}

func (x actions) TestRemoteASRClient(rawURL string) {
	a := x.a
	urlTrimmed := strings.TrimSpace(rawURL)
	a.state.RemoteASR.ClientTesting = true
	a.state.RemoteASR.ClientStatus = ""
	a.invalidate()
	go func() {
		prefs := a.preferences().RemoteASR
		clientID, err := a.remoteASRIdentities().LoadIdentity("client")
		if err != nil || clientID == nil || prefs.ServerPubKey == "" {
			a.post(func() {
				a.state.RemoteASR.ClientTesting = false
				a.state.RemoteASR.ClientStatus = arion.RemoteASRTestUnauthorized
			})
			return
		}
		client, err := remoteasr.NewClient(urlTrimmed, clientID, prefs.ServerPubKey)
		if err != nil {
			status := arion.RemoteASRTestInvalidURL
			if !errors.Is(err, remoteasr.ErrInvalidURL) {
				status = arion.RemoteASRTestUnauthorized
			}
			a.post(func() {
				a.state.RemoteASR.ClientTesting = false
				a.state.RemoteASR.ClientStatus = status
			})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		code, _ := client.CheckHealth(ctx)
		cancel()
		a.post(func() {
			a.state.RemoteASR.ClientTesting = false
			a.state.RemoteASR.ClientStatus = string(code)
		})
	}()
}

func (x actions) ConfigureRemoteASRServer(enabled bool, port int) {
	a := x.a
	if port < 1 || port > 65535 {
		a.state.RemoteASR.ServerFailure = arion.RemoteASRServerFailPort
		a.invalidate()
		return
	}
	x.UpdatePreferences(func(p *application.Preferences) {
		p.RemoteASR.ServerEnabled = enabled
		p.RemoteASR.ServerPort = port
	})
	a.state.RemoteASR.ServerFailure = ""
	a.invalidate()
	go func() {
		var serverID *remoteasr.Identity
		var err error
		if enabled {
			serverID, err = a.ensureRemoteASRIdentity("server")
			if err != nil {
				a.post(func() {
					a.state.RemoteASR.ServerFailure = arion.RemoteASRStoreFailed
				})
				return
			}
		} else {
			serverID, _ = a.remoteASRIdentities().LoadIdentity("server")
		}
		_ = a.remoteASRServer.Configure(enabled, port, serverID)
		srvStatus := a.remoteASRServer.Status()
		a.post(func() {
			a.applyRemoteASRServerStatus(srvStatus)
		})
	}()
}

func (x actions) CreateRemoteASRPairingTicket() {
	a := x.a
	go func() {
		_, _ = a.remoteASRServer.CreatePairingTicket(remoteasr.DefaultPairingTicketTTL)
	}()
}

func (x actions) CancelRemoteASRPairingTicket() {
	a := x.a
	go func() {
		a.remoteASRServer.CancelPairingTicket()
	}()
}

func (x actions) RevokeRemoteASRDevice(deviceID string) {
	a := x.a
	go func() {
		_ = a.remoteASRServer.RevokeDevice(deviceID)
	}()
}
