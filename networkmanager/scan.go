package networkmanager

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sort"
	"time"

	"github.com/0xbytejay/go-netprov/wifi"
	"github.com/godbus/dbus/v5"
)

const (
	apPrivacy = 0x1
	secPSK    = 0x100
	sec8021x  = 0x200
	secSAE    = 0x400
	secOWE    = 0x800
	secOWETM  = 0x1000
	secSuiteB = 0x2000
)

type accessPoint struct {
	wifi.AccessPoint
	path     dbus.ObjectPath
	strength byte
	owe      bool
}

// Scan requests a fresh scan and waits until NetworkManager changes LastScan.
// RSSI is an approximation derived from NetworkManager's 0–100 quality.
func (b *Backend) Scan(ctx context.Context) ([]wifi.AccessPoint, error) {
	ctx, cancel := b.withContext(ctx, b.scanWait)
	defer cancel()
	if err := b.acquire(ctx); err != nil {
		return nil, err
	}
	defer func() { <-b.operation }()

	before, err := get[int64](b, ctx, b.device, wirelessIF, "LastScan")
	if err != nil {
		return nil, err
	}
	if err := b.call(ctx, b.device, wirelessIF+".RequestScan", []any{properties{}}); err != nil {
		return nil, err
	}
	ticker := time.NewTicker(b.poll)
	defer ticker.Stop()
	for {
		last, err := get[int64](b, ctx, b.device, wirelessIF, "LastScan")
		if err != nil {
			return nil, err
		}
		if last > before {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
	points, err := b.accessPoints(ctx)
	if err != nil {
		return nil, err
	}
	sort.SliceStable(points, func(i, j int) bool {
		return points[i].strength > points[j].strength
	})
	result := make([]wifi.AccessPoint, len(points))
	for i, ap := range points {
		result[i] = ap.AccessPoint
	}
	return result, nil
}

func (b *Backend) accessPoints(ctx context.Context) ([]accessPoint, error) {
	var paths []dbus.ObjectPath
	if err := b.call(ctx, b.device, wirelessIF+".GetAllAccessPoints", nil, &paths); err != nil {
		return nil, err
	}
	points := make([]accessPoint, 0, len(paths))
	for _, path := range paths {
		ap, err := b.readAccessPoint(ctx, path)
		if isMissing(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		points = append(points, ap)
	}
	return points, nil
}

func (b *Backend) readAccessPoint(ctx context.Context, path dbus.ObjectPath) (accessPoint, error) {
	props, err := b.getAll(ctx, path, accessPointIF)
	if err != nil {
		return accessPoint{}, err
	}
	ssid, validSSID := value[[]byte](props, "Ssid")
	address, _ := value[string](props, "HwAddress")
	bssid, macErr := net.ParseMAC(address)
	freq, validFreq := value[uint32](props, "Frequency")
	strength, validStrength := value[byte](props, "Strength")
	flags, validFlags := value[uint32](props, "Flags")
	wpa, validWPA := value[uint32](props, "WpaFlags")
	rsn, validRSN := value[uint32](props, "RsnFlags")
	if !validSSID || len(ssid) > 32 || macErr != nil || len(bssid) != 6 ||
		!validFreq || !validStrength || !validFlags || !validWPA || !validRSN {
		return accessPoint{}, errors.New("NetworkManager access point properties are incomplete or invalid")
	}
	return accessPoint{
		AccessPoint: wifi.AccessPoint{
			SSID: bytes.Clone(ssid), BSSID: bytes.Clone(bssid), Channel: frequencyChannel(freq),
			RSSI: -100 + int32(min(strength, 100))/2, AuthMode: securityMode(flags, wpa, rsn),
		},
		path: path, strength: strength, owe: (wpa|rsn)&(secOWE|secOWETM) != 0,
	}, nil
}

func frequencyChannel(freq uint32) uint32 {
	switch {
	case freq == 2484:
		return 14
	case freq >= 2412 && freq <= 2472 && (freq-2407)%5 == 0:
		return (freq - 2407) / 5
	case freq >= 4910 && freq <= 4980 && (freq-4000)%5 == 0:
		return (freq - 4000) / 5
	case freq >= 5005 && freq <= 5895 && (freq-5000)%5 == 0:
		return (freq - 5000) / 5
	case freq == 5935:
		return 2
	case freq >= 5955 && freq <= 7115 && (freq-5950)%5 == 0:
		return (freq - 5950) / 5
	case freq >= 58320 && freq <= 69120 && (freq-56160)%2160 == 0:
		return (freq - 56160) / 2160
	default:
		return 0
	}
}

func securityMode(flags, wpa, rsn uint32) wifi.AuthMode {
	security := wpa | rsn
	switch {
	case security&secSAE != 0 && security&secPSK != 0:
		return wifi.WPA2WPA3PSK
	case security&secSAE != 0:
		return wifi.WPA3PSK
	case wpa&secPSK != 0 && rsn&secPSK != 0:
		return wifi.WPAWPA2PSK
	case rsn&secPSK != 0:
		return wifi.WPA2PSK
	case wpa&secPSK != 0:
		return wifi.WPAPSK
	case security&(sec8021x|secSuiteB) != 0:
		return wifi.WPA2Enterprise
	case security&(secOWE|secOWETM) != 0:
		return wifi.Open
	case security == 0 && flags&apPrivacy != 0:
		return wifi.WEP
	case security != 0:
		// The public AuthMode does not have an unknown-protected value.
		return wifi.WPA2Enterprise
	default:
		return wifi.Open
	}
}

func chooseAccessPoint(points []accessPoint, config wifi.Config) *accessPoint {
	var best, preferred *accessPoint
	for i := range points {
		ap := &points[i]
		if !bytes.Equal(ap.SSID, config.SSID) ||
			(len(config.BSSID) != 0 && !bytes.Equal(ap.BSSID, config.BSSID)) ||
			(config.Channel != 0 && ap.Channel != uint32(config.Channel)) {
			continue
		}
		if best == nil || ap.strength > best.strength {
			best = ap
		}
		if ap.AuthMode != wifi.WPA2Enterprise && (config.Passphrase == "") == (ap.AuthMode == wifi.Open) &&
			(preferred == nil || ap.strength > preferred.strength) {
			preferred = ap
		}
	}
	if preferred != nil {
		return preferred
	}
	return best
}
