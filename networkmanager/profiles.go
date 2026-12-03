package networkmanager

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/0xbytejay/go-netprov/wifi"
	"github.com/godbus/dbus/v5"
)

const (
	profilePrefix = "GoNetProv-"
	wirelessType  = "802-11-wireless"
	securityType  = wirelessType + "-security"
	ownerKey      = "go-netprov.managed"
)

type managedProfile struct {
	path dbus.ObjectPath
	uuid string
	ssid []byte
}

func (b *Backend) managedProfiles(ctx context.Context) ([]managedProfile, error) {
	var paths []dbus.ObjectPath
	if err := b.call(ctx, settingsPath, settingsIF+".ListConnections", nil, &paths); err != nil {
		return nil, err
	}
	var profiles []managedProfile
	for _, path := range paths {
		var settings connectionSettings
		err := b.call(ctx, path, profileIF+".GetSettings", nil, &settings)
		if isMissing(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if profile, ok := ownedProfile(settings, b.iface, path); ok {
			profiles = append(profiles, profile)
		}
	}
	return profiles, nil
}

func ownedProfile(settings connectionSettings, iface string, path dbus.ObjectPath) (managedProfile, bool) {
	data, _ := value[map[string]string](settings["user"], "data")
	id, _ := value[string](settings["connection"], "id")
	typ, _ := value[string](settings["connection"], "type")
	interfaceName, _ := value[string](settings["connection"], "interface-name")
	uuid, _ := value[string](settings["connection"], "uuid")
	ssid, _ := value[[]byte](settings[wirelessType], "ssid")
	if data[ownerKey] != "1" || !strings.HasPrefix(id, profilePrefix) || typ != wirelessType ||
		interfaceName != iface || uuid == "" || len(ssid) == 0 {
		return managedProfile{}, false
	}
	return managedProfile{path: path, uuid: uuid, ssid: bytes.Clone(ssid)}, true
}

func newUUID() string {
	var random [16]byte
	// Go 1.25's crypto/rand.Read always fills the complete buffer.
	rand.Read(random[:])
	random[6] = (random[6] & 0x0f) | 0x40
	random[8] = (random[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", random[:4], random[4:6], random[6:8], random[8:10], random[10:])
}

func profileSettings(config wifi.Config, ap *accessPoint, iface, uuid string) (connectionSettings, error) {
	security, err := connectionSecurity(config.Passphrase, ap)
	if err != nil {
		return nil, &wifi.ConnectionError{Reason: wifi.AuthenticationFailed, Err: err}
	}
	settings := connectionSettings{
		"connection": {
			"id":             dbus.MakeVariant(profilePrefix + strconv.QuoteToASCII(string(config.SSID))),
			"uuid":           dbus.MakeVariant(uuid),
			"type":           dbus.MakeVariant(wirelessType),
			"interface-name": dbus.MakeVariant(iface),
			"autoconnect":    dbus.MakeVariant(true),
		},
		wirelessType: {
			"ssid": dbus.MakeVariant(bytes.Clone(config.SSID)),
			"mode": dbus.MakeVariant("infrastructure"),
		},
		"ipv4": {"method": dbus.MakeVariant("auto")},
		"ipv6": {"method": dbus.MakeVariant("auto")},
		"user": {"data": dbus.MakeVariant(map[string]string{ownerKey: "1"})},
	}
	if len(config.BSSID) != 0 {
		settings[wirelessType]["bssid"] = dbus.MakeVariant(bytes.Clone(config.BSSID))
	}
	if security != nil {
		settings[securityType] = security
	}
	return settings, nil
}

func connectionSecurity(passphrase string, ap *accessPoint) (properties, error) {
	if !utf8.ValidString(passphrase) || strings.ContainsRune(passphrase, '\x00') {
		return nil, errors.New("Wi-Fi passphrase is not a valid D-Bus string")
	}
	auth := wifi.WPA2PSK
	if ap != nil {
		auth = ap.AuthMode
	} else if passphrase == "" {
		auth = wifi.Open
	}
	switch auth {
	case wifi.Open:
		if passphrase != "" {
			return nil, errors.New("this Wi-Fi network does not accept a passphrase")
		}
		if ap != nil && ap.owe {
			return properties{"key-mgmt": dbus.MakeVariant("owe")}, nil
		}
		return nil, nil
	case wifi.WPA2Enterprise:
		return nil, errors.New("this Wi-Fi network needs authentication beyond a passphrase")
	case wifi.WEP:
		if !((len(passphrase) == 5 || len(passphrase) == 13) && printableASCII(passphrase)) &&
			!((len(passphrase) == 10 || len(passphrase) == 26) && hexadecimal(passphrase)) {
			return nil, errors.New("WEP needs a 5- or 13-character ASCII key or a 10- or 26-character hexadecimal key")
		}
		return properties{
			"key-mgmt": dbus.MakeVariant("none"), "wep-key0": dbus.MakeVariant(passphrase),
			"wep-key-type": dbus.MakeVariant(uint32(1)),
		}, nil
	case wifi.WPA3PSK:
		if passphrase == "" {
			return nil, errors.New("a Wi-Fi passphrase is required")
		}
		return properties{"key-mgmt": dbus.MakeVariant("sae"), "psk": dbus.MakeVariant(passphrase)}, nil
	default:
		if !(len(passphrase) >= 8 && len(passphrase) <= 63 && printableASCII(passphrase)) &&
			!(len(passphrase) == 64 && hexadecimal(passphrase)) {
			return nil, errors.New("WPA-Personal needs an 8- to 63-character ASCII passphrase or a 64-character hexadecimal key")
		}
		return properties{"key-mgmt": dbus.MakeVariant("wpa-psk"), "psk": dbus.MakeVariant(passphrase)}, nil
	}
}

func printableASCII(text string) bool {
	for _, c := range []byte(text) {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func hexadecimal(text string) bool {
	_, err := hex.DecodeString(text)
	return err == nil
}

// Reset removes only profiles marked as owned by this backend on its interface.
func (b *Backend) Reset(ctx context.Context) error {
	ctx, cancel := b.withContext(ctx, 15*time.Second)
	defer cancel()
	if err := b.acquire(ctx); err != nil {
		return err
	}
	defer func() { <-b.operation }()
	profiles, err := b.managedProfiles(ctx)
	if err != nil {
		return err
	}
	var failures []error
	for _, profile := range profiles {
		if err := b.call(ctx, profile.path, profileIF+".Delete", nil); err != nil && !isMissing(err) {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}
