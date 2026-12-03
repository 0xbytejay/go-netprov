//go:build linux && !baremetal

// GoNetProv local extension. See UPSTREAM.md for the upstream baseline.
package bluetooth

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/godbus/dbus/v5"
)

// GATTRequest carries peer identity and ATT options from BlueZ.
// See https://github.com/bluez/bluez/blob/master/doc/org.bluez.GattCharacteristic.rst.
type GATTRequest struct {
	Device           string
	Offset           uint16
	MTU              uint16
	Link             string
	WriteType        string
	PrepareAuthorize bool
}

// GATTError names one of the documented org.bluez.Error.* ATT error mappings.
// Message must not contain request contents or secrets.
type GATTError struct{ Name, Message string }

func (e *GATTError) Error() string { return e.Name + ": " + e.Message }

// SetRequestHandlers installs peer-aware callbacks. Call before AddService.
// Dynamic responses are deliberately omitted from the shared Value property.
func (c *Characteristic) SetRequestHandlers(read func(GATTRequest) ([]byte, error), write func(GATTRequest, []byte) error) {
	c.readRequest, c.writeRequest = read, write
}

func parseGATTRequest(options map[string]dbus.Variant) (GATTRequest, error) {
	r := GATTRequest{MTU: 23}
	path, ok := options["device"].Value().(dbus.ObjectPath)
	if !ok || !path.IsValid() || !strings.HasPrefix(string(path), "/org/bluez/") {
		return r, &GATTError{"NotAuthorized", "missing peer identity"}
	}
	r.Device = string(path)
	for key, target := range map[string]*uint16{"offset": &r.Offset, "mtu": &r.MTU} {
		if value, exists := options[key]; exists {
			n, ok := value.Value().(uint16)
			if !ok {
				return r, &GATTError{"Failed", "invalid " + key}
			}
			*target = n
		}
	}
	if r.MTU < 23 || r.MTU > 517 {
		return r, &GATTError{"Failed", "invalid ATT MTU"}
	}
	if v, exists := options["link"]; exists {
		var ok bool
		r.Link, ok = v.Value().(string)
		if !ok || (r.Link != "LE" && r.Link != "BR/EDR") {
			return r, &GATTError{"Failed", "invalid link"}
		}
	}
	if v, exists := options["type"]; exists {
		var ok bool
		r.WriteType, ok = v.Value().(string)
		if !ok {
			return r, &GATTError{"Failed", "invalid write type"}
		}
	}
	if v, exists := options["prepare-authorize"]; exists {
		var ok bool
		r.PrepareAuthorize, ok = v.Value().(bool)
		if !ok {
			return r, &GATTError{"Failed", "invalid prepare authorization"}
		}
	}
	return r, nil
}

func gattDBusError(err error) *dbus.Error {
	if err == nil {
		return nil
	}
	var e *GATTError
	if errors.As(err, &e) {
		switch e.Name {
		case "Failed", "InProgress", "NotPermitted", "NotAuthorized", "InvalidOffset", "NotSupported", "InvalidValueLength", "ImproperlyConfigured", "NotConnected":
			return dbus.NewError("org.bluez.Error."+e.Name, []any{e.Message})
		}
	}
	return dbus.NewError("org.bluez.Error.Failed", []any{"GATT operation failed"})
}

func readGATTValue(value []byte, options map[string]dbus.Variant) ([]byte, *dbus.Error) {
	var offset uint16
	if v, exists := options["offset"]; exists {
		var ok bool
		offset, ok = v.Value().(uint16)
		if !ok {
			return nil, gattDBusError(&GATTError{"InvalidOffset", "invalid offset"})
		}
	}
	if int(offset) > len(value) {
		return nil, gattDBusError(&GATTError{"InvalidOffset", "offset exceeds value"})
	}
	return append([]byte{}, value[int(offset):]...), nil
}

type bluezDescriptor struct{ value []byte }

func (d *bluezDescriptor) ReadValue(options map[string]dbus.Variant) ([]byte, *dbus.Error) {
	return readGATTValue(d.value, options)
}

// WatchConnections reports peer removal and returns errors for BlueZ restarts.
// Cancel ctx and drain the returned channel before Reset.
func (a *Adapter) WatchConnections(ctx context.Context, callback func(string, bool)) (<-chan error, error) {
	if a.bus == nil {
		return nil, errors.New("bluetooth: adapter not enabled")
	}
	var bluezOwner string
	if err := a.bus.BusObject().Call("org.freedesktop.DBus.GetNameOwner", 0, "org.bluez").Store(&bluezOwner); err != nil {
		return nil, err
	}
	rules := [][]dbus.MatchOption{
		{dbus.WithMatchSender("org.bluez"), dbus.WithMatchInterface("org.freedesktop.DBus.Properties"), dbus.WithMatchMember("PropertiesChanged"), dbus.WithMatchArg(0, "org.bluez.Device1")},
		{dbus.WithMatchSender("org.bluez"), dbus.WithMatchInterface("org.freedesktop.DBus.ObjectManager"), dbus.WithMatchMember("InterfacesRemoved")},
		{dbus.WithMatchSender("org.freedesktop.DBus"), dbus.WithMatchInterface("org.freedesktop.DBus"), dbus.WithMatchMember("NameOwnerChanged"), dbus.WithMatchArg(0, "org.bluez")},
	}
	signals := make(chan *dbus.Signal, 64)
	a.bus.Signal(signals)
	for i, rule := range rules {
		if err := a.bus.AddMatchSignal(rule...); err != nil {
			for _, prior := range rules[:i] {
				_ = a.bus.RemoveMatchSignal(prior...)
			}
			a.bus.RemoveSignal(signals)
			return nil, err
		}
	}
	done := make(chan error, 1)
	go func() {
		defer close(done)
		defer a.bus.RemoveSignal(signals)
		defer func() {
			for _, rule := range rules {
				_ = a.bus.RemoveMatchSignal(rule...)
			}
		}()
		prefix := string(a.adapter.Path()) + "/dev_"
		for {
			select {
			case <-ctx.Done():
				return
			case <-a.bus.Context().Done():
				done <- errors.New("bluetooth: system bus disconnected")
				return
			case sig, ok := <-signals:
				if !ok {
					done <- errors.New("bluetooth: signal stream closed")
					return
				}
				switch sig.Name {
				case "org.freedesktop.DBus.NameOwnerChanged":
					if sig.Sender != "org.freedesktop.DBus" || len(sig.Body) != 3 || sig.Body[0] != "org.bluez" {
						continue
					}
					done <- errors.New("bluetooth: BlueZ service restarted")
					return
				case "org.freedesktop.DBus.Properties.PropertiesChanged":
					if sig.Sender != bluezOwner || !strings.HasPrefix(string(sig.Path), prefix) || len(sig.Body) < 2 || sig.Body[0] != "org.bluez.Device1" {
						continue
					}
					props, ok := sig.Body[1].(map[string]dbus.Variant)
					if !ok {
						continue
					}
					if connected, ok := props["Connected"].Value().(bool); ok {
						callback(string(sig.Path), connected)
					}
				case "org.freedesktop.DBus.ObjectManager.InterfacesRemoved":
					if sig.Sender != bluezOwner || len(sig.Body) != 2 {
						continue
					}
					path, ok := sig.Body[0].(dbus.ObjectPath)
					if !ok || !strings.HasPrefix(string(path), prefix) {
						continue
					}
					ifaces, ok := sig.Body[1].([]string)
					if !ok {
						continue
					}
					for _, iface := range ifaces {
						if iface == "org.bluez.Device1" {
							callback(string(path), false)
							break
						}
					}
				}
			}
		}
	}()
	return done, nil
}

// CheckGATTSupport fails before advertising if this controller cannot host GATT.
func (a *Adapter) CheckGATTSupport() error {
	var objects map[dbus.ObjectPath]map[string]map[string]dbus.Variant
	if err := a.bluez.Call("org.freedesktop.DBus.ObjectManager.GetManagedObjects", 0).Store(&objects); err != nil {
		return err
	}
	ifaces := objects[a.adapter.Path()]
	for _, name := range []string{"org.bluez.GattManager1", "org.bluez.LEAdvertisingManager1"} {
		if _, ok := ifaces[name]; !ok {
			return fmt.Errorf("bluetooth: adapter lacks %s", name)
		}
	}
	return nil
}

// PowerOn enables the controller via BlueZ; it does not invoke shell tools.
func (a *Adapter) PowerOn() error {
	return a.adapter.SetProperty("org.bluez.Adapter1.Powered", dbus.MakeVariant(true))
}

func linuxAdvertisementType(t AdvertisingType) string {
	if t == AdvertisingTypeInd || t == AdvertisingTypeDirectInd {
		return "peripheral"
	}
	return "broadcast"
}
