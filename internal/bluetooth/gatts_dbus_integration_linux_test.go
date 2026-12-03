//go:build linux && !baremetal

package bluetooth

import (
	"bufio"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/prop"
)

// The test starts an isolated session bus and a fake BlueZ service, never the
// system bus, kernel HCI, or real Bluetooth hardware. dbus-daemon is test-only.
func TestGoNetProvDBusRegistrationAndPeerCallbacks(t *testing.T) {
	exe, err := exec.LookPath("dbus-daemon")
	if err != nil {
		t.Skip("dbus-daemon not installed")
	}
	cmd := exec.Command(exe, "--session", "--nofork", "--print-address=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	address, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", strings.TrimSpace(address))
	bus, err := dbus.Connect(strings.TrimSpace(address))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bus.Close() })
	if _, err := bus.RequestName("org.bluez", dbus.NameFlagDoNotQueue); err != nil {
		t.Fatal(err)
	}
	fake := &fakeGoNetProvBlueZ{bus: bus}
	for _, iface := range []string{"org.bluez.GattManager1", "org.bluez.LEAdvertisingManager1"} {
		if err := bus.Export(fake, "/org/bluez/hci0", iface); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := prop.Export(bus, "/org/bluez/hci0", map[string]map[string]*prop.Prop{"org.bluez.Adapter1": {
		"Address": {Value: "AA:BB:CC:DD:EE:00"}, "Powered": {Value: true, Writable: true},
		"Alias": {Value: "test", Writable: true}, "Discoverable": {Value: false, Writable: true},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := bus.Export(fake, "/", "org.freedesktop.DBus.ObjectManager"); err != nil {
		t.Fatal(err)
	}
	a := NewAdapter("hci0")
	if err := a.Enable(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Reset() })
	a.SetConnectionStateHandler(nil)
	if err := a.CheckGATTSupport(); err != nil {
		t.Fatal(err)
	}
	handle := &Characteristic{}
	handle.SetRequestHandlers(func(r GATTRequest) ([]byte, error) { return []byte(r.Device), nil }, func(r GATTRequest, value []byte) error {
		if r.Device != "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01" || string(value) != "request" {
			return fmt.Errorf("wrong peer or value")
		}
		return nil
	})
	service := &Service{UUID: New16BitUUID(0x1234), Characteristics: []CharacteristicConfig{{Handle: handle, UUID: New16BitUUID(0x5678), Flags: CharacteristicReadPermission | CharacteristicWritePermission, Descriptors: []DescriptorConfig{{UUID: New16BitUUID(0x2901), Value: []byte("prov-session")}}}}}
	if err := a.AddService(service); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	owner, objects := fake.owner, fake.objects
	fake.mu.Unlock()
	var charPath, descPath dbus.ObjectPath
	for path, ifaces := range objects {
		if props, ok := ifaces["org.bluez.GattCharacteristic1"]; ok {
			charPath = path
			if _, exists := props["Value"]; exists {
				t.Fatal("dynamic response exposed through shared Value")
			}
		}
		if props, ok := ifaces["org.bluez.GattDescriptor1"]; ok {
			descPath = path
			if props["UUID"].Value().(string) != New16BitUUID(0x2901).String() {
				t.Fatal("wrong descriptor UUID")
			}
		}
	}
	if charPath == "" || descPath == "" {
		t.Fatalf("missing characteristic/descriptor: %v", objects)
	}
	var desc []byte
	if err := bus.Object(owner, descPath).Call("org.bluez.GattDescriptor1.ReadValue", 0, map[string]dbus.Variant{}).Store(&desc); err != nil || string(desc) != "prov-session" {
		t.Fatalf("descriptor read = %q,%v", desc, err)
	}
	options := map[string]dbus.Variant{"device": dbus.MakeVariant(dbus.ObjectPath("/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01")), "mtu": dbus.MakeVariant(uint16(247))}
	char := bus.Object(owner, charPath)
	if err := char.Call("org.bluez.GattCharacteristic1.WriteValue", 0, []byte("request"), options).Err; err != nil {
		t.Fatal(err)
	}
	var read []byte
	if err := char.Call("org.bluez.GattCharacteristic1.ReadValue", 0, options).Store(&read); err != nil || string(read) != "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01" {
		t.Fatalf("read = %q,%v", read, err)
	}
	// A second local D-Bus process cannot spoof the device option.
	untrusted, err := dbus.Connect(strings.TrimSpace(address))
	if err != nil {
		t.Fatal(err)
	}
	defer untrusted.Close()
	if err := untrusted.Object(owner, charPath).Call("org.bluez.GattCharacteristic1.ReadValue", 0, options).Err; err == nil {
		t.Fatal("untrusted bus client read response")
	}
	adv := a.DefaultAdvertisement()
	if err := adv.Configure(AdvertisementOptions{LocalName: "GoNetProv", AdvertisementType: AdvertisingTypeInd}); err != nil {
		t.Fatal(err)
	}
	if err := adv.Start(); err != nil {
		t.Fatal(err)
	}
	if err := adv.Stop(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	disconnected := make(chan string, 1)
	done, err := a.WatchConnections(ctx, func(path string, connected bool) {
		if !connected {
			disconnected <- path
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	device := dbus.ObjectPath("/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01")
	if err := bus.Emit(device, "org.freedesktop.DBus.Properties.PropertiesChanged", "org.bluez.Device1", map[string]dbus.Variant{"Connected": dbus.MakeVariant(false)}, []string{}); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-disconnected:
		if got != string(device) {
			t.Fatal(got)
		}
	case <-time.After(time.Second):
		t.Fatal("disconnect signal not received")
	}
	cancel()
	<-done
	if err := a.RemoveService(service); err != nil {
		t.Fatal(err)
	}
}

type fakeGoNetProvBlueZ struct {
	bus     *dbus.Conn
	mu      sync.Mutex
	owner   string
	objects map[dbus.ObjectPath]map[string]map[string]dbus.Variant
}

func (f *fakeGoNetProvBlueZ) GetManagedObjects() (map[dbus.ObjectPath]map[string]map[string]dbus.Variant, *dbus.Error) {
	return map[dbus.ObjectPath]map[string]map[string]dbus.Variant{"/org/bluez/hci0": {"org.bluez.GattManager1": {}, "org.bluez.LEAdvertisingManager1": {}}}, nil
}
func (f *fakeGoNetProvBlueZ) RegisterApplication(path dbus.ObjectPath, _ map[string]dbus.Variant, sender dbus.Sender) *dbus.Error {
	var objects map[dbus.ObjectPath]map[string]map[string]dbus.Variant
	if err := f.bus.Object(string(sender), path).Call("org.freedesktop.DBus.ObjectManager.GetManagedObjects", 0).Store(&objects); err != nil {
		return dbus.MakeFailedError(err)
	}
	f.mu.Lock()
	f.owner, f.objects = string(sender), objects
	f.mu.Unlock()
	return nil
}
func (*fakeGoNetProvBlueZ) UnregisterApplication(dbus.ObjectPath) *dbus.Error { return nil }
func (f *fakeGoNetProvBlueZ) RegisterAdvertisement(path dbus.ObjectPath, _ map[string]dbus.Variant, sender dbus.Sender) *dbus.Error {
	var properties map[string]dbus.Variant
	if err := f.bus.Object(string(sender), path).Call("org.freedesktop.DBus.Properties.GetAll", 0, "org.bluez.LEAdvertisement1").Store(&properties); err != nil {
		return dbus.MakeFailedError(err)
	}
	if properties["Type"].Value() != "peripheral" {
		return dbus.NewError("org.bluez.Error.Failed", []any{"not connectable"})
	}
	return nil
}
func (*fakeGoNetProvBlueZ) UnregisterAdvertisement(dbus.ObjectPath) *dbus.Error { return nil }
