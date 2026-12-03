package networkmanager

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/0xbytejay/go-netprov/wifi"
	"github.com/godbus/dbus/v5"
)

// Connect saves a managed profile and waits for NetworkManager to activate it.
// A canceled wait does not remove the saved profile or control later automatic
// connection attempts by NetworkManager.
func (b *Backend) Connect(ctx context.Context, config wifi.Config) error {
	if err := config.Validate(); err != nil {
		return err
	}
	config.SSID = bytes.Clone(config.SSID)
	config.BSSID = bytes.Clone(config.BSSID)
	ctx, cancel := b.withContext(ctx, b.actWait)
	defer cancel()
	if err := b.acquire(ctx); err != nil {
		return err
	}
	defer func() { <-b.operation }()

	points, err := b.accessPoints(ctx)
	if err != nil {
		return err
	}
	ap := chooseAccessPoint(points, config)
	apPath := noObject
	if ap != nil {
		apPath = ap.path
	} else if config.Channel != 0 {
		return &wifi.ConnectionError{Reason: wifi.NetworkNotFound, Err: errors.New("Wi-Fi network was not found on the requested channel")}
	}

	profiles, err := b.managedProfiles(ctx)
	if err != nil {
		return err
	}
	var existing managedProfile
	for _, profile := range profiles {
		if bytes.Equal(profile.ssid, config.SSID) {
			existing = profile
			break
		}
	}
	uuid := existing.uuid
	if uuid == "" {
		uuid = newUUID()
	}
	settings, err := profileSettings(config, ap, b.iface, uuid)
	if err != nil {
		return err
	}

	signals, unsubscribe, err := b.watchActivation(ctx)
	if err != nil {
		return err
	}
	defer unsubscribe()
	var active dbus.ObjectPath
	if objectExists(existing.path) {
		if err := b.call(ctx, existing.path, profileIF+".Update", []any{settings}); err != nil {
			return &wifi.ConnectionError{Reason: wifi.UnknownFailure, Err: err}
		}
		err = b.call(ctx, manager, service+".ActivateConnection", []any{existing.path, b.device, apPath}, &active)
	} else {
		var profile dbus.ObjectPath
		var result properties
		opts := properties{"persist": dbus.MakeVariant("disk")}
		err = b.call(ctx, manager, service+".AddAndActivateConnection2", []any{settings, b.device, apPath, opts}, &profile, &active, &result)
	}
	if err != nil {
		return &wifi.ConnectionError{Reason: wifi.UnknownFailure, Err: err}
	}
	if !objectExists(active) {
		return &wifi.ConnectionError{Reason: wifi.UnknownFailure, Err: errors.New("NetworkManager did not return an active connection")}
	}
	return b.waitActivation(ctx, active, signals)
}

func (b *Backend) watchActivation(ctx context.Context) (<-chan *dbus.Signal, func(), error) {
	if b.conn == nil {
		return nil, func() {}, nil
	}
	// The path of the new active connection is unknown until the method
	// returns. Register first and filter the received signals by path.
	match := []dbus.MatchOption{
		dbus.WithMatchSender(service), dbus.WithMatchInterface(activeIF), dbus.WithMatchMember("StateChanged"),
	}
	signals := make(chan *dbus.Signal, 32)
	b.conn.Signal(signals)
	if err := b.conn.AddMatchSignalContext(ctx, match...); err != nil {
		b.conn.RemoveSignal(signals)
		return nil, nil, callError(ctx, "subscribe to NetworkManager activation", err)
	}
	return signals, func() {
		b.conn.RemoveSignal(signals)
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = b.conn.RemoveMatchSignalContext(cleanup, match...)
	}, nil
}

func (b *Backend) waitActivation(ctx context.Context, path dbus.ObjectPath, signals <-chan *dbus.Signal) error {
	ticker := time.NewTicker(b.poll)
	defer ticker.Stop()
	var signalFailure error
	for {
		activeState, err := get[uint32](b, ctx, path, activeIF, "State")
		if err != nil && !isMissing(err) {
			return err
		}
		ended := isMissing(err) || activeState == activeDeactivated
		device, err := b.getAll(ctx, b.device, deviceIF)
		if err != nil {
			return err
		}
		deviceState, _ := value[uint32](device, "State")
		activePath, _ := value[dbus.ObjectPath](device, "ActiveConnection")
		// A deactivation signal can arrive before either the activation
		// reply or the property reads. Inspect queued signals before
		// returning a generic error for a vanished active connection.
		for len(signals) != 0 {
			if err := activationSignal(<-signals, path); err != nil {
				signalFailure = err
			}
		}
		if activeState == activeActivated && deviceState == deviceActivated && activePath == path {
			return nil
		}
		if ended || signalFailure != nil || (activePath == path && deviceState == deviceFailed) {
			reason := deviceReason(device)
			reasonApplies := reason != 0 && (deviceState == deviceFailed || deviceState == deviceDisconnected)
			if reasonApplies && reasonForDevice(reason) != wifi.UnknownFailure {
				return deviceFailure(reason)
			}
			if signalFailure != nil {
				return signalFailure
			}
			if reasonApplies {
				return deviceFailure(reason)
			}
			return &wifi.ConnectionError{Reason: wifi.UnknownFailure, Err: errors.New("NetworkManager deactivated the Wi-Fi connection")}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		case signal, ok := <-signals:
			if !ok {
				signals = nil
			} else if err := activationSignal(signal, path); err != nil {
				signalFailure = err
			}
		}
	}
}

func activationSignal(signal *dbus.Signal, path dbus.ObjectPath) error {
	if signal == nil || signal.Path != path || signal.Name != activeIF+".StateChanged" || len(signal.Body) != 2 {
		return nil
	}
	state, validState := signal.Body[0].(uint32)
	reason, validReason := signal.Body[1].(uint32)
	if validState && validReason && state == activeDeactivated {
		return activeFailure(reason)
	}
	return nil
}
