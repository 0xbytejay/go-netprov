// Package wifi defines the network backend used by provisioning services.
package wifi

import (
	"context"
	"errors"
	"fmt"
)

type AuthMode uint32

const (
	Open AuthMode = iota
	WEP
	WPAPSK
	WPA2PSK
	WPAWPA2PSK
	WPA2Enterprise
	WPA3PSK
	WPA2WPA3PSK
)

type State uint8

const (
	Connected State = iota
	Connecting
	Disconnected
	ConnectionFailed
)

type FailureReason uint8

const (
	AuthenticationFailed FailureReason = iota
	NetworkNotFound
	UnknownFailure
)

type Config struct {
	SSID       []byte
	Passphrase string
	BSSID      []byte
	Channel    int32
}

// String deliberately omits the passphrase.
func (c Config) String() string { return fmt.Sprintf("Wi-Fi SSID %q", c.SSID) }

func (c Config) Validate() error {
	if len(c.SSID) == 0 || len(c.SSID) > 32 {
		return errors.New("SSID must contain 1 to 32 bytes")
	}
	if len(c.BSSID) != 0 && len(c.BSSID) != 6 {
		return errors.New("BSSID must contain 6 bytes")
	}
	if c.Channel < 0 || c.Channel > 233 {
		return errors.New("invalid Wi-Fi channel")
	}
	if len(c.Passphrase) > 64 {
		return errors.New("Wi-Fi passphrase exceeds 64 bytes")
	}
	return nil
}

type AccessPoint struct {
	SSID     []byte
	BSSID    []byte
	Channel  uint32
	RSSI     int32
	AuthMode AuthMode
}

type Status struct {
	State       State
	Failure     FailureReason
	SSID        []byte
	BSSID       []byte
	Channel     int32
	AuthMode    AuthMode
	IPv4Address string
}

// Backend provides Wi-Fi operations. Connect returns when activation succeeds
// or fails; the provisioning manager invokes it asynchronously.
type Backend interface {
	Scan(context.Context) ([]AccessPoint, error)
	Connect(context.Context, Config) error
	Status(context.Context) (Status, error)
}

// Resetter is optional and resets only profiles owned by the backend.
type Resetter interface {
	Reset(context.Context) error
}

type ConnectionError struct {
	Reason FailureReason
	Err    error
}

func (e *ConnectionError) Error() string { return fmt.Sprintf("Wi-Fi activation failed: %v", e.Err) }
func (e *ConnectionError) Unwrap() error { return e.Err }
