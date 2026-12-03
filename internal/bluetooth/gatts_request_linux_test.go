//go:build linux && !baremetal

package bluetooth

import (
	"bytes"
	"errors"
	"testing"

	"github.com/godbus/dbus/v5"
)

func testGATTOptions() map[string]dbus.Variant {
	return map[string]dbus.Variant{
		"device": dbus.MakeVariant(dbus.ObjectPath("/org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF")),
		"offset": dbus.MakeVariant(uint16(3)), "mtu": dbus.MakeVariant(uint16(247)),
		"link": dbus.MakeVariant("LE"), "prepare-authorize": dbus.MakeVariant(true),
	}
}

func TestGoNetProvPeerAndATTOptions(t *testing.T) {
	options := testGATTOptions()
	r, err := parseGATTRequest(options)
	if err != nil {
		t.Fatal(err)
	}
	if r.Device != "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF" || r.Offset != 3 || r.MTU != 247 || !r.PrepareAuthorize {
		t.Fatalf("request = %+v", r)
	}
	for _, key := range []string{"device", "offset", "mtu", "link", "prepare-authorize"} {
		bad := testGATTOptions()
		bad[key] = dbus.MakeVariant([]byte{1})
		if _, err := parseGATTRequest(bad); err == nil {
			t.Fatalf("accepted wrong type for %s", key)
		}
	}
	delete(options, "device")
	if _, err := parseGATTRequest(options); err == nil {
		t.Fatal("accepted anonymous peer")
	}
}

func TestGoNetProvCallbacksRequireBlueZSender(t *testing.T) {
	called := false
	c := &bluezChar{bluezOwner: ":1.42", readRequest: func(r GATTRequest) ([]byte, error) { called = true; return []byte(r.Device), nil }, writeRequest: func(r GATTRequest, b []byte) error { called = true; return nil }}
	options := testGATTOptions()
	if _, err := c.ReadValue(options, ":1.43"); err == nil || err.Name != "org.bluez.Error.NotAuthorized" {
		t.Fatalf("untrusted read = %v", err)
	}
	if err := c.WriteValue([]byte{1}, options, ":1.43"); err == nil || err.Name != "org.bluez.Error.NotAuthorized" {
		t.Fatalf("untrusted write = %v", err)
	}
	if called {
		t.Fatal("untrusted caller reached application")
	}
	if _, err := c.ReadValue(options, ":1.42"); err != nil || !called {
		t.Fatalf("trusted read = %v", err)
	}
}

func TestGoNetProvDescriptorOffsetAndEmptyRead(t *testing.T) {
	d := &bluezDescriptor{value: []byte("prov-session")}
	value, err := d.ReadValue(map[string]dbus.Variant{"offset": dbus.MakeVariant(uint16(5))})
	if err != nil || !bytes.Equal(value, []byte("session")) {
		t.Fatalf("descriptor = %q,%v", value, err)
	}
	value, err = d.ReadValue(map[string]dbus.Variant{"offset": dbus.MakeVariant(uint16(12))})
	if err != nil || len(value) != 0 {
		t.Fatalf("descriptor EOF = %q,%v", value, err)
	}
	_, err = d.ReadValue(map[string]dbus.Variant{"offset": dbus.MakeVariant(uint16(13))})
	if err == nil || err.Name != "org.bluez.Error.InvalidOffset" {
		t.Fatalf("invalid descriptor offset = %v", err)
	}
}

func TestGoNetProvErrorMappingDoesNotExposeSecrets(t *testing.T) {
	err := gattDBusError(errors.New("secret contents"))
	if err.Name != "org.bluez.Error.Failed" || err.Body[0] != "GATT operation failed" {
		t.Fatalf("error = %v", err)
	}
	err = gattDBusError(&GATTError{Name: "InvalidValueLength", Message: "too long"})
	if err.Name != "org.bluez.Error.InvalidValueLength" {
		t.Fatal(err)
	}
}

func TestGoNetProvConnectableAdvertisingType(t *testing.T) {
	if linuxAdvertisementType(AdvertisingTypeInd) != "peripheral" {
		t.Fatal("connectable advertisement marked broadcast")
	}
	if linuxAdvertisementType(AdvertisingTypeNonConnInd) != "broadcast" {
		t.Fatal("nonconnectable advertisement marked peripheral")
	}
}
