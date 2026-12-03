// Package mock provides a deterministic in-memory Wi-Fi backend for examples
// and protocol tests. It never changes a machine's network configuration.
package mock

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"time"

	"github.com/0xbytejay/go-netprov/wifi"
)

type Network struct {
	AccessPoint wifi.AccessPoint
	Passphrase  string
}

type Backend struct {
	mu         sync.Mutex
	networks   []Network
	status     wifi.Status
	delay      time.Duration
	generation uint64
}

// New uses the example network GoNetProv-Demo / test-password when no networks
// are supplied. These are mock credentials and never used with a real adapter.
func New(networks ...Network) *Backend {
	if len(networks) == 0 {
		networks = []Network{{AccessPoint: wifi.AccessPoint{SSID: []byte("GoNetProv-Demo"), BSSID: []byte{2, 0, 0, 0, 0, 1}, Channel: 6, RSSI: -42, AuthMode: wifi.WPA2PSK}, Passphrase: "test-password"}}
	}
	copyNetworks := make([]Network, len(networks))
	for i, network := range networks {
		copyNetworks[i] = network
		copyNetworks[i].AccessPoint.SSID = bytes.Clone(network.AccessPoint.SSID)
		copyNetworks[i].AccessPoint.BSSID = bytes.Clone(network.AccessPoint.BSSID)
	}
	return &Backend{networks: copyNetworks, status: wifi.Status{State: wifi.Disconnected}, delay: 100 * time.Millisecond}
}

func (b *Backend) Scan(ctx context.Context) ([]wifi.AccessPoint, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	points := make([]wifi.AccessPoint, len(b.networks))
	for i, network := range b.networks {
		points[i] = network.AccessPoint
		points[i].SSID = bytes.Clone(points[i].SSID)
		points[i].BSSID = bytes.Clone(points[i].BSSID)
	}
	return points, nil
}

func (b *Backend) Connect(ctx context.Context, cfg wifi.Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	cfg.SSID, cfg.BSSID = bytes.Clone(cfg.SSID), bytes.Clone(cfg.BSSID)
	b.mu.Lock()
	previous := b.status
	if previous.State == wifi.Connecting {
		previous = wifi.Status{State: wifi.Disconnected}
	}
	b.generation++
	generation := b.generation
	b.status = wifi.Status{State: wifi.Connecting}
	b.mu.Unlock()
	timer := time.NewTimer(b.delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if generation != b.generation {
		return context.Canceled
	}
	if err := ctx.Err(); err != nil {
		b.status = previous
		return err
	}
	for _, network := range b.networks {
		point := network.AccessPoint
		if !bytes.Equal(cfg.SSID, point.SSID) || (len(cfg.BSSID) != 0 && !bytes.Equal(cfg.BSSID, point.BSSID)) ||
			(cfg.Channel != 0 && uint32(cfg.Channel) != point.Channel) {
			continue
		}
		if cfg.Passphrase != network.Passphrase {
			b.status = wifi.Status{State: wifi.ConnectionFailed, Failure: wifi.AuthenticationFailed}
			return &wifi.ConnectionError{Reason: wifi.AuthenticationFailed, Err: errors.New("mock credentials rejected")}
		}
		b.status = wifi.Status{State: wifi.Connected, SSID: bytes.Clone(point.SSID), BSSID: bytes.Clone(point.BSSID), Channel: int32(point.Channel), AuthMode: point.AuthMode, IPv4Address: "192.0.2.10"}
		return nil
	}
	b.status = wifi.Status{State: wifi.ConnectionFailed, Failure: wifi.NetworkNotFound}
	return &wifi.ConnectionError{Reason: wifi.NetworkNotFound, Err: errors.New("mock network not found")}
}

func (b *Backend) Status(ctx context.Context) (wifi.Status, error) {
	if err := ctx.Err(); err != nil {
		return wifi.Status{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	status := b.status
	status.SSID = bytes.Clone(status.SSID)
	status.BSSID = bytes.Clone(status.BSSID)
	return status, nil
}

func (b *Backend) Reset(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.generation++
	b.status = wifi.Status{State: wifi.Disconnected}
	return nil
}
