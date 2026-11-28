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

func (a *App) remoteASRSecrets() keystore.Catalog {
	return keystore.Catalog{Service: desktopProfile(mygo.IsDev())}
}

func (a *App) loadRemoteASR() {
	prefs := a.preferences().RemoteASR
	store := a.remoteASRSecrets()

	clientKey, clientErr := store.Get(keystore.RemoteASRClientKeyAccount)
	if errors.Is(clientErr, account.ErrNotFound) {
		clientKey = ""
		clientErr = nil
	}
	serverKey, serverErr := store.Get(keystore.RemoteASRServerKeyAccount)
	if errors.Is(serverErr, account.ErrNotFound) {
		serverKey = ""
		serverErr = nil
	}

	if clientErr == nil {
		_ = a.remoteASRRouter.Configure(prefs.ClientEnabled, prefs.RemoteURL, clientKey)
	}
	if serverErr == nil {
		_ = a.remoteASRServer.Configure(prefs.ServerEnabled, prefs.ServerPort, serverKey)
	}

	srvStatus := a.remoteASRServer.Status()
	a.post(func() {
		a.state.RemoteASR.ClientHasKey = clientKey != ""
		a.state.RemoteASR.ServerHasKey = serverKey != ""
		a.state.RemoteASR.ServerKey = serverKey
		a.applyRemoteASRServerStatus(srvStatus)
		a.clearUnavailableModelFailure()
		a.updateTray()
	})
}

func (a *App) applyRemoteASRServerStatus(s remoteasr.ServerStatus) {
	a.state.RemoteASR.ServerRunning = s.Running
	a.state.RemoteASR.ServerPort = s.Port
	a.state.RemoteASR.ServerURL = s.URL
	a.state.RemoteASR.ServerFailure = string(s.Failure)
}

func (x actions) SaveRemoteASRClient(enabled bool, rawURL, secret string) {
	a := x.a
	urlTrimmed := strings.TrimSpace(rawURL)
	secretTrimmed := strings.TrimSpace(secret)
	x.UpdatePreferences(func(p *application.Preferences) {
		p.RemoteASR.ClientEnabled = enabled
		p.RemoteASR.RemoteURL = urlTrimmed
	})
	a.state.RemoteASR.ClientStatus = ""
	a.invalidate()
	go func() {
		store := a.remoteASRSecrets()
		effectiveKey := secretTrimmed
		if effectiveKey != "" {
			if err := store.Put(keystore.RemoteASRClientKeyAccount, effectiveKey); err != nil {
				a.post(func() {
					a.state.RemoteASR.ClientStatus = arion.RemoteASRStoreFailed
				})
				return
			}
		} else {
			saved, err := store.Get(keystore.RemoteASRClientKeyAccount)
			if err == nil {
				effectiveKey = saved
			}
		}
		configErr := a.remoteASRRouter.Configure(enabled, urlTrimmed, effectiveKey)
		a.post(func() {
			a.state.RemoteASR.ClientHasKey = effectiveKey != ""
			if enabled && urlTrimmed != "" && configErr != nil {
				a.state.RemoteASR.ClientStatus = arion.RemoteASRTestInvalidURL
			}
			a.clearUnavailableModelFailure()
			a.updateTray()
		})
	}()
}

func (x actions) ClearRemoteASRClient() {
	a := x.a
	x.UpdatePreferences(func(p *application.Preferences) {
		p.RemoteASR.RemoteURL = ""
	})
	a.state.RemoteASR.ClientHasKey = false
	a.state.RemoteASR.ClientStatus = ""
	a.invalidate()
	go func() {
		_ = a.remoteASRRouter.Configure(false, "", "")
		_ = a.remoteASRSecrets().Delete(keystore.RemoteASRClientKeyAccount)
		a.post(func() {
			a.state.RemoteASR.ClientHasKey = false
			a.state.RemoteASR.ClientStatus = ""
			a.updateTray()
		})
	}()
}

func (x actions) TestRemoteASRClient(rawURL, secret string) {
	a := x.a
	urlTrimmed := strings.TrimSpace(rawURL)
	secretTrimmed := strings.TrimSpace(secret)
	a.state.RemoteASR.ClientTesting = true
	a.state.RemoteASR.ClientStatus = ""
	a.invalidate()
	go func() {
		effectiveKey := secretTrimmed
		if effectiveKey == "" {
			if saved, err := a.remoteASRSecrets().Get(keystore.RemoteASRClientKeyAccount); err == nil {
				effectiveKey = saved
			}
		}
		client, err := remoteasr.NewClient(urlTrimmed, effectiveKey)
		if err != nil {
			a.post(func() {
				a.state.RemoteASR.ClientTesting = false
				a.state.RemoteASR.ClientStatus = arion.RemoteASRTestInvalidURL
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

func (x actions) ConfigureRemoteASRServer(enabled bool, port int, secret string) {
	a := x.a
	secretTrimmed := strings.TrimSpace(secret)
	if port < 1 || port > 65535 {
		a.state.RemoteASR.ServerFailure = arion.RemoteASRServerFailPort
		a.invalidate()
		return
	}
	if enabled && secretTrimmed == "" {
		if generated, err := remoteasr.GenerateSecret(); err == nil {
			secretTrimmed = generated
		}
	}
	x.UpdatePreferences(func(p *application.Preferences) {
		p.RemoteASR.ServerEnabled = enabled
		p.RemoteASR.ServerPort = port
	})
	a.state.RemoteASR.ServerFailure = ""
	a.invalidate()
	go func() {
		store := a.remoteASRSecrets()
		if secretTrimmed != "" {
			if err := store.Put(keystore.RemoteASRServerKeyAccount, secretTrimmed); err != nil {
				a.post(func() {
					a.state.RemoteASR.ServerFailure = arion.RemoteASRStoreFailed
				})
				return
			}
		} else {
			_ = store.Delete(keystore.RemoteASRServerKeyAccount)
		}
		_ = a.remoteASRServer.Configure(enabled, port, secretTrimmed)
		srvStatus := a.remoteASRServer.Status()
		a.post(func() {
			a.state.RemoteASR.ServerKey = secretTrimmed
			a.state.RemoteASR.ServerHasKey = secretTrimmed != ""
			a.applyRemoteASRServerStatus(srvStatus)
		})
	}()
}

func (x actions) GenerateRemoteASRServerKey() {
	a := x.a
	generated, err := remoteasr.GenerateSecret()
	if err != nil {
		return
	}
	prefs := a.preferences().RemoteASR
	port := prefs.ServerPort
	if port < 1 || port > 65535 {
		port = application.DefaultRemoteASRPort
	}
	x.ConfigureRemoteASRServer(prefs.ServerEnabled, port, generated)
}
