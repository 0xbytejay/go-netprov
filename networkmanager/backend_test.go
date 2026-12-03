package networkmanager

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/0xbytejay/go-netprov/wifi"
	"github.com/godbus/dbus/v5"
)

const (
	testDevice = manager + "/Devices/1"
	testAP     = manager + "/AccessPoint/1"
	testActive = manager + "/ActiveConnection/2"
	testIP4    = manager + "/IP4Config/1"
)

type fakeCall func(context.Context, dbus.ObjectPath, string, []any) ([]any, error)

func (f fakeCall) Call(ctx context.Context, path dbus.ObjectPath, method string, args []any, dest ...any) error {
	response, err := f(ctx, path, method, args)
	if err != nil {
		return err
	}
	return dbus.Store(response, dest...)
}

func wifiDevice(extra properties) properties {
	result := properties{"DeviceType": dbus.MakeVariant(uint32(deviceTypeWiFi)), "Interface": dbus.MakeVariant("wlan0")}
	for key, val := range extra {
		result[key] = val
	}
	return result
}

func sampleAP(ssid []byte, strength byte) properties {
	return properties{
		"Ssid": dbus.MakeVariant(ssid), "HwAddress": dbus.MakeVariant("00:11:22:33:44:55"),
		"Frequency": dbus.MakeVariant(uint32(5180)), "Strength": dbus.MakeVariant(strength),
		"Flags": dbus.MakeVariant(uint32(apPrivacy)), "WpaFlags": dbus.MakeVariant(uint32(0)),
		"RsnFlags": dbus.MakeVariant(uint32(secPSK | secSAE)),
	}
}

func testBackend(t *testing.T, bus fakeCall) *Backend {
	t.Helper()
	b, err := Open(context.Background(), Options{Interface: "wlan0", Bus: bus, PollInterval: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b
}

func TestScanWaitsForNewLastScan(t *testing.T) {
	ssid := []byte{0xff, 'L', 0}
	lastReads := 0
	requested := false
	removed := manager + "/AccessPoint/2"
	b := testBackend(t, func(_ context.Context, path dbus.ObjectPath, method string, args []any) ([]any, error) {
		switch {
		case path == manager && method == service+".GetDevices":
			return []any{[]dbus.ObjectPath{testDevice}}, nil
		case path == testDevice && method == propertiesIF+".GetAll":
			return []any{wifiDevice(nil)}, nil
		case path == testDevice && method == propertiesIF+".Get" && reflect.DeepEqual(args, []any{wirelessIF, "LastScan"}):
			lastReads++
			if lastReads >= 3 {
				return []any{dbus.MakeVariant(int64(17))}, nil
			}
			return []any{dbus.MakeVariant(int64(10))}, nil
		case path == testDevice && method == wirelessIF+".RequestScan":
			requested = true
			if !reflect.DeepEqual(args, []any{properties{}}) {
				t.Fatal("scan options were not an empty a{sv}")
			}
			return nil, nil
		case path == testDevice && method == wirelessIF+".GetAllAccessPoints":
			if !requested || lastReads < 3 {
				t.Fatal("scan results queried before LastScan changed")
			}
			return []any{[]dbus.ObjectPath{removed, testAP}}, nil
		case path == testAP && method == propertiesIF+".GetAll":
			return []any{sampleAP(ssid, 82)}, nil
		case path == removed && method == propertiesIF+".GetAll":
			return nil, dbus.NewError("org.freedesktop.DBus.Error.UnknownObject", nil)
		}
		return nil, fmt.Errorf("unexpected call %s %s", path, method)
	})
	aps, err := b.Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := wifi.AccessPoint{SSID: ssid, BSSID: []byte{0, 17, 34, 51, 68, 85}, Channel: 36, RSSI: -59, AuthMode: wifi.WPA2WPA3PSK}
	if !reflect.DeepEqual(aps, []wifi.AccessPoint{want}) {
		t.Fatalf("scan results = %#v, want %#v", aps, want)
	}
}

func TestScanCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := testBackend(t, func(_ context.Context, path dbus.ObjectPath, method string, _ []any) ([]any, error) {
		switch method {
		case service + ".GetDevices":
			return []any{[]dbus.ObjectPath{testDevice}}, nil
		case propertiesIF + ".GetAll":
			return []any{wifiDevice(nil)}, nil
		case propertiesIF + ".Get":
			return []any{dbus.MakeVariant(int64(10))}, nil
		case wirelessIF + ".RequestScan":
			cancel()
			return nil, nil
		default:
			t.Fatalf("unexpected call after cancellation: %s %s", path, method)
			return nil, nil
		}
	})
	if _, err := b.Scan(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Scan returned %v", err)
	}
}

func TestConnectUpdatesOnlyOwnedProfileAndWaitsForActivation(t *testing.T) {
	config := wifi.Config{SSID: []byte("Lab"), Passphrase: "labpassword"}
	owned, foreign := settingsPath+"/1", settingsPath+"/2"
	profile, err := profileSettings(config, nil, "wlan0", "original-uuid")
	if err != nil {
		t.Fatal(err)
	}
	outside, err := profileSettings(config, nil, "wlan0", "foreign-uuid")
	if err != nil {
		t.Fatal(err)
	}
	delete(outside, "user")
	opened, updates, activations, polls := false, 0, 0, 0
	b := testBackend(t, func(_ context.Context, path dbus.ObjectPath, method string, args []any) ([]any, error) {
		switch {
		case path == manager && method == service+".GetDevices":
			return []any{[]dbus.ObjectPath{testDevice}}, nil
		case path == testDevice && method == propertiesIF+".GetAll" && !opened:
			opened = true
			return []any{wifiDevice(nil)}, nil
		case path == testDevice && method == wirelessIF+".GetAllAccessPoints":
			return []any{[]dbus.ObjectPath{testAP}}, nil
		case path == testAP && method == propertiesIF+".GetAll":
			return []any{sampleAP(config.SSID, 80)}, nil
		case path == settingsPath && method == settingsIF+".ListConnections":
			return []any{[]dbus.ObjectPath{foreign, owned}}, nil
		case path == foreign && method == profileIF+".GetSettings":
			return []any{outside}, nil
		case path == owned && method == profileIF+".GetSettings":
			return []any{profile}, nil
		case path == owned && method == profileIF+".Update":
			updates++
			settings := args[0].(connectionSettings)
			got, _ := ownedProfile(settings, "wlan0", owned)
			if got.uuid != "original-uuid" || dbus.SignatureOf(settings).String() != "a{sa{sv}}" {
				t.Fatal("update did not preserve UUID, ownership, and D-Bus settings signature")
			}
			return nil, nil
		case path == manager && method == service+".ActivateConnection":
			activations++
			if !reflect.DeepEqual(args, []any{owned, testDevice, testAP}) {
				t.Fatal("wrong profile, interface, or AP selected")
			}
			return []any{testActive}, nil
		case path == testActive && method == propertiesIF+".Get":
			polls++
			return []any{dbus.MakeVariant(uint32(activeActivated))}, nil
		case path == testDevice && method == propertiesIF+".GetAll":
			active := manager + "/ActiveConnection/1"
			if polls >= 2 {
				active = testActive
			}
			return []any{wifiDevice(properties{
				"State": dbus.MakeVariant(uint32(deviceActivated)), "ActiveConnection": dbus.MakeVariant(active),
			})}, nil
		}
		return nil, fmt.Errorf("unexpected call %s %s", path, method)
	})
	if err := b.Connect(context.Background(), config); err != nil {
		t.Fatal(err)
	}
	if updates != 1 || activations != 1 || polls != 2 {
		t.Fatalf("updates=%d activations=%d polls=%d", updates, activations, polls)
	}
}

func TestConnectPersistsProfileAndReportsNetworkNotFound(t *testing.T) {
	config := wifi.Config{SSID: []byte("Unavailable"), Passphrase: "goodpassword"}
	opened, added := false, false
	b := testBackend(t, func(_ context.Context, path dbus.ObjectPath, method string, args []any) ([]any, error) {
		switch {
		case path == manager && method == service+".GetDevices":
			return []any{[]dbus.ObjectPath{testDevice}}, nil
		case path == testDevice && method == propertiesIF+".GetAll" && !opened:
			opened = true
			return []any{wifiDevice(nil)}, nil
		case path == testDevice && method == wirelessIF+".GetAllAccessPoints", path == settingsPath && method == settingsIF+".ListConnections":
			return []any{[]dbus.ObjectPath{}}, nil
		case path == manager && method == service+".AddAndActivateConnection2":
			added = true
			settings, opts := args[0].(connectionSettings), args[3].(properties)
			if opts["persist"].Value() != "disk" || args[2] != noObject || settings[securityType]["key-mgmt"].Value() != "wpa-psk" {
				t.Fatal("activation is not an unrestricted persistent PSK profile")
			}
			return []any{settingsPath + "/1", testActive, properties{}}, nil
		case path == testActive && method == propertiesIF+".Get":
			return nil, dbus.NewError("org.freedesktop.DBus.Error.UnknownMethod", nil)
		case path == testDevice && method == propertiesIF+".GetAll":
			return []any{wifiDevice(properties{
				"State": dbus.MakeVariant(uint32(deviceFailed)), "ActiveConnection": dbus.MakeVariant(noObject),
				"StateReason": dbus.MakeVariant(struct{ State, Reason uint32 }{deviceFailed, deviceSSIDNotFound}),
			})}, nil
		}
		return nil, fmt.Errorf("unexpected call %s %s", path, method)
	})
	var failure *wifi.ConnectionError
	err := b.Connect(context.Background(), config)
	if !added || !errors.As(err, &failure) || failure.Reason != wifi.NetworkNotFound {
		t.Fatalf("Connect returned %v, want a persisted request and NetworkNotFound", err)
	}
}

func TestStatusReadsAPAndIPv4Address(t *testing.T) {
	b := testBackend(t, func(_ context.Context, path dbus.ObjectPath, method string, args []any) ([]any, error) {
		switch {
		case path == manager && method == service+".GetDevices":
			return []any{[]dbus.ObjectPath{testDevice}}, nil
		case path == testDevice && method == propertiesIF+".GetAll":
			return []any{wifiDevice(properties{"State": dbus.MakeVariant(uint32(deviceActivated)), "Ip4Config": dbus.MakeVariant(testIP4)})}, nil
		case path == testDevice && method == propertiesIF+".Get" && reflect.DeepEqual(args, []any{wirelessIF, "ActiveAccessPoint"}):
			return []any{dbus.MakeVariant(testAP)}, nil
		case path == testAP && method == propertiesIF+".GetAll":
			return []any{sampleAP([]byte("Lab"), 80)}, nil
		case path == testIP4 && method == propertiesIF+".Get" && reflect.DeepEqual(args, []any{ip4ConfigIF, "AddressData"}):
			return []any{dbus.MakeVariant([]properties{{"address": dbus.MakeVariant("192.0.2.8")}})}, nil
		}
		return nil, fmt.Errorf("unexpected call %s %s", path, method)
	})
	status, err := b.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if status.State != wifi.Connected || !bytes.Equal(status.SSID, []byte("Lab")) || status.Channel != 36 ||
		status.IPv4Address != "192.0.2.8" || status.AuthMode != wifi.WPA2WPA3PSK {
		t.Fatalf("unexpected status %#v", status)
	}
}

func TestResetDoesNotDeleteForeignProfiles(t *testing.T) {
	config := wifi.Config{SSID: []byte("Lab")}
	owned, foreign, otherDevice := settingsPath+"/1", settingsPath+"/2", settingsPath+"/3"
	profiles := make(map[dbus.ObjectPath]connectionSettings)
	for path, iface := range map[dbus.ObjectPath]string{owned: "wlan0", foreign: "wlan0", otherDevice: "wlan1"} {
		settings, err := profileSettings(config, nil, iface, "test-uuid")
		if err != nil {
			t.Fatal(err)
		}
		profiles[path] = settings
	}
	delete(profiles[foreign], "user")
	var removed []dbus.ObjectPath
	b := testBackend(t, func(_ context.Context, path dbus.ObjectPath, method string, _ []any) ([]any, error) {
		switch method {
		case service + ".GetDevices":
			return []any{[]dbus.ObjectPath{testDevice}}, nil
		case propertiesIF + ".GetAll":
			return []any{wifiDevice(nil)}, nil
		case settingsIF + ".ListConnections":
			return []any{[]dbus.ObjectPath{foreign, owned, otherDevice}}, nil
		case profileIF + ".GetSettings":
			return []any{profiles[path]}, nil
		case profileIF + ".Delete":
			removed = append(removed, path)
			return nil, nil
		}
		return nil, fmt.Errorf("unexpected call %s %s", path, method)
	})
	if err := b.Reset(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(removed, []dbus.ObjectPath{owned}) {
		t.Fatalf("Reset removed %v, want %s", removed, owned)
	}
}

func TestFrequencyAndSecurity(t *testing.T) {
	for freq, channel := range map[uint32]uint32{0: 0, 2412: 1, 2484: 14, 5180: 36, 5935: 2, 5955: 1, 7115: 233, 58320: 1} {
		if got := frequencyChannel(freq); got != channel {
			t.Errorf("%d MHz maps to %d, want %d", freq, got, channel)
		}
	}
	for _, test := range []struct {
		flags, wpa, rsn uint32
		mode            wifi.AuthMode
	}{
		{0, 0, 0, wifi.Open}, {apPrivacy, 0, 0, wifi.WEP}, {apPrivacy, secPSK, secPSK, wifi.WPAWPA2PSK},
		{apPrivacy, 0, secSAE, wifi.WPA3PSK}, {apPrivacy, 0, secPSK | secSAE, wifi.WPA2WPA3PSK},
		{apPrivacy, 0, sec8021x, wifi.WPA2Enterprise}, {apPrivacy, 0, secOWE, wifi.Open},
	} {
		if got := securityMode(test.flags, test.wpa, test.rsn); got != test.mode {
			t.Errorf("securityMode(%#x,%#x,%#x)=%v, want %v", test.flags, test.wpa, test.rsn, got, test.mode)
		}
	}
}

func TestSensitiveDBusErrorBodyIsRedacted(t *testing.T) {
	const sensitive = "secret-value-never-in-errors"
	err := callError(context.Background(), service+".AddAndActivateConnection2",
		dbus.NewError(settingsIF+".InvalidConnection", []any{sensitive}))
	if !strings.Contains(err.Error(), "InvalidConnection") || strings.Contains(err.Error(), sensitive) {
		t.Fatal("D-Bus error body was not redacted or the error name was lost")
	}
}

func TestActivationSignalReportsFailureAfterObjectDisappears(t *testing.T) {
	signals := make(chan *dbus.Signal, 1)
	discovered := false
	b := testBackend(t, func(_ context.Context, path dbus.ObjectPath, method string, _ []any) ([]any, error) {
		switch {
		case path == manager && method == service+".GetDevices":
			return []any{[]dbus.ObjectPath{testDevice}}, nil
		case path == testDevice && method == propertiesIF+".GetAll" && !discovered:
			discovered = true
			return []any{wifiDevice(nil)}, nil
		case path == testActive && method == propertiesIF+".Get":
			return nil, dbus.NewError("org.freedesktop.DBus.Error.UnknownObject", nil)
		case path == testDevice && method == propertiesIF+".GetAll":
			signals <- &dbus.Signal{
				Path: testActive, Name: activeIF + ".StateChanged",
				Body: []any{uint32(activeDeactivated), uint32(activeNoSecrets)},
			}
			return []any{wifiDevice(properties{
				"State": dbus.MakeVariant(uint32(deviceDisconnected)),
				"StateReason": dbus.MakeVariantWithSignature(
					[]any{uint32(deviceDisconnected), uint32(3)}, dbus.ParseSignatureMust("(uu)")),
			})}, nil
		}
		return nil, fmt.Errorf("unexpected call %s %s", path, method)
	})
	var failure *wifi.ConnectionError
	err := b.waitActivation(context.Background(), testActive, signals)
	if !errors.As(err, &failure) || failure.Reason != wifi.AuthenticationFailed {
		t.Fatalf("activation error = %v, want AuthenticationFailed", err)
	}
}
