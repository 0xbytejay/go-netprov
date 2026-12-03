package networkmanager

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/0xbytejay/go-netprov/wifi"
	"github.com/godbus/dbus/v5"
)

const (
	service       = "org.freedesktop.NetworkManager"
	manager       = dbus.ObjectPath("/org/freedesktop/NetworkManager")
	deviceIF      = service + ".Device"
	wirelessIF    = deviceIF + ".Wireless"
	accessPointIF = service + ".AccessPoint"
	activeIF      = service + ".Connection.Active"
	ip4ConfigIF   = service + ".IP4Config"
	settingsIF    = service + ".Settings"
	profileIF     = settingsIF + ".Connection"
	settingsPath  = manager + "/Settings"
	propertiesIF  = "org.freedesktop.DBus.Properties"
	noObject      = dbus.ObjectPath("/")

	deviceTypeWiFi     = 2
	deviceDisconnected = 30
	devicePrepare      = 40
	deviceActivated    = 100
	deviceFailed       = 120
	activeActivated    = 2
	activeDeactivated  = 4

	deviceNoSecrets    = 7
	deviceSSIDNotFound = 53
	activeNoSecrets    = 9
	activeLoginFailed  = 10
)

type properties = map[string]dbus.Variant
type connectionSettings = map[string]properties

// Bus calls the NetworkManager service. args contains the method inputs and
// dest contains pointers to its outputs. An Options.Bus is owned by its caller.
type Bus interface {
	Call(ctx context.Context, path dbus.ObjectPath, method string, args []any, dest ...any) error
}

// Options selects a Wi-Fi interface and controls operation deadlines.
type Options struct {
	// Interface defaults to the sole Wi-Fi interface. With multiple Wi-Fi
	// devices, specify the intended interface explicitly.
	Interface string
	// Zero values use 20 seconds, 60 seconds, and 200 milliseconds.
	ScanTimeout       time.Duration
	ActivationTimeout time.Duration
	PollInterval      time.Duration
	// Bus defaults to a private connection to the Linux system bus.
	Bus Bus
}

// Backend implements Wi-Fi provisioning for a NetworkManager device. AP
// selection, activation, and profile removal are serialized per backend.
type Backend struct {
	bus       Bus
	conn      *dbus.Conn
	device    dbus.ObjectPath
	iface     string
	scanWait  time.Duration
	actWait   time.Duration
	poll      time.Duration
	operation chan struct{}
	life      context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	closeErr  error
}

var (
	_ wifi.Backend  = (*Backend)(nil)
	_ wifi.Resetter = (*Backend)(nil)
)

type systemBus struct{ conn *dbus.Conn }

func (b systemBus) Call(ctx context.Context, path dbus.ObjectPath, method string, args []any, dest ...any) error {
	return b.conn.Object(service, path).CallWithContext(ctx, method, 0, args...).Store(dest...)
}

// Open discovers the requested Wi-Fi device. The context bounds discovery and
// does not determine the lifetime of a successfully opened backend.
func Open(ctx context.Context, opts Options) (*Backend, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if opts.ScanTimeout < 0 || opts.ActivationTimeout < 0 || opts.PollInterval < 0 {
		return nil, errors.New("NetworkManager timeouts and polling interval must be positive")
	}
	life, cancel := context.WithCancel(context.Background())
	b := &Backend{
		bus: opts.Bus, life: life, cancel: cancel, operation: make(chan struct{}, 1),
		scanWait: durationOr(opts.ScanTimeout, 20*time.Second),
		actWait:  durationOr(opts.ActivationTimeout, 60*time.Second),
		poll:     durationOr(opts.PollInterval, 200*time.Millisecond),
	}
	if b.bus == nil {
		stop := context.AfterFunc(ctx, cancel)
		conn, err := dbus.ConnectSystemBus(dbus.WithContext(life))
		stop()
		if err != nil {
			cancel()
			return nil, callError(ctx, "open system D-Bus", err)
		}
		b.conn = conn
		b.bus = systemBus{conn}
	}
	device, iface, err := b.findDevice(ctx, opts.Interface)
	if err != nil {
		_ = b.Close()
		return nil, err
	}
	b.device, b.iface = device, iface
	return b, nil
}

func durationOr(value, fallback time.Duration) time.Duration {
	if value == 0 {
		return fallback
	}
	return value
}

// Close cancels outstanding calls and closes a system bus opened by Open.
// NetworkManager retains its configured profiles and connections.
func (b *Backend) Close() error {
	b.closeOnce.Do(func() {
		b.cancel()
		if b.conn != nil {
			b.closeErr = b.conn.Close()
		}
	})
	return b.closeErr
}

func (b *Backend) withContext(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	stop := context.AfterFunc(b.life, cancel)
	if b.life.Err() != nil {
		cancel()
	}
	return ctx, func() {
		stop()
		cancel()
	}
}

func (b *Backend) acquire(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case b.operation <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-b.operation
			return err
		}
		return nil
	}
}

func (b *Backend) findDevice(ctx context.Context, requested string) (dbus.ObjectPath, string, error) {
	var paths []dbus.ObjectPath
	if err := b.call(ctx, manager, service+".GetDevices", nil, &paths); err != nil {
		return noObject, "", err
	}
	var selected dbus.ObjectPath
	var name string
	for _, path := range paths {
		props, err := b.getAll(ctx, path, deviceIF)
		if isMissing(err) {
			continue
		}
		if err != nil {
			return noObject, "", err
		}
		kind, _ := value[uint32](props, "DeviceType")
		iface, _ := value[string](props, "Interface")
		if kind != deviceTypeWiFi || iface == "" || (requested != "" && iface != requested) {
			continue
		}
		if selected != "" {
			return noObject, "", errors.New("multiple Wi-Fi devices found; specify an interface")
		}
		selected, name = path, iface
	}
	if selected == "" {
		if requested != "" {
			return noObject, "", fmt.Errorf("NetworkManager Wi-Fi interface %q not found", requested)
		}
		return noObject, "", errors.New("NetworkManager has no Wi-Fi device")
	}
	return selected, name, nil
}

type dbusCallError struct{ method, name string }

func (e *dbusCallError) Error() string {
	if e.name != "" {
		return e.method + " failed: " + e.name
	}
	return e.method + " failed"
}

// Keep D-Bus error bodies out of errors: a peer can repeat credentials from a
// settings request. The structured error name is enough to classify failures.
func callError(ctx context.Context, method string, err error) error {
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return fmt.Errorf("%s: %w", method, ctx.Err())
	}
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("%s: %w", method, context.Canceled)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s: %w", method, context.DeadlineExceeded)
	}
	var busErr dbus.Error
	var ptr *dbus.Error
	if errors.As(err, &ptr) && ptr != nil {
		busErr = *ptr
	} else {
		_ = errors.As(err, &busErr)
	}
	// Accept only the well-known error namespaces and their identifier suffix.
	name := safeErrorName(busErr.Name)
	return &dbusCallError{method, name}
}

func safeErrorName(name string) string {
	if !strings.HasPrefix(name, "org.freedesktop.DBus.Error.") && !strings.HasPrefix(name, service+".") {
		return ""
	}
	for _, c := range name {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '.' && c != '_' {
			return ""
		}
	}
	return name
}

func (b *Backend) call(ctx context.Context, path dbus.ObjectPath, method string, args []any, dest ...any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return callError(ctx, method, b.bus.Call(ctx, path, method, args, dest...))
}

func (b *Backend) getAll(ctx context.Context, path dbus.ObjectPath, iface string) (properties, error) {
	var result properties
	err := b.call(ctx, path, propertiesIF+".GetAll", []any{iface}, &result)
	return result, err
}

func get[T any](b *Backend, ctx context.Context, path dbus.ObjectPath, iface, property string) (T, error) {
	var result T
	var response dbus.Variant
	if err := b.call(ctx, path, propertiesIF+".Get", []any{iface, property}, &response); err != nil {
		return result, err
	}
	value, ok := response.Value().(T)
	if !ok {
		return result, fmt.Errorf("NetworkManager property %s.%s has an unexpected type", iface, property)
	}
	return value, nil
}

func value[T any](props properties, name string) (T, bool) {
	val, ok := props[name].Value().(T)
	return val, ok
}

func objectExists(path dbus.ObjectPath) bool { return path.IsValid() && path != noObject }

func isMissing(err error) bool {
	var busErr *dbusCallError
	if !errors.As(err, &busErr) {
		return false
	}
	switch busErr.name {
	case "org.freedesktop.DBus.Error.UnknownObject", "org.freedesktop.DBus.Error.UnknownInterface",
		"org.freedesktop.DBus.Error.UnknownMethod",
		service + ".UnknownConnection", wirelessIF + ".AccessPointNotFound":
		return true
	}
	return false
}

func reasonForDevice(reason uint32) wifi.FailureReason {
	switch reason {
	case deviceNoSecrets:
		return wifi.AuthenticationFailed
	case deviceSSIDNotFound:
		return wifi.NetworkNotFound
	default:
		return wifi.UnknownFailure
	}
}

func deviceFailure(reason uint32) error {
	return &wifi.ConnectionError{Reason: reasonForDevice(reason), Err: fmt.Errorf("NetworkManager device state reason %d", reason)}
}

func activeFailure(reason uint32) error {
	kind := wifi.UnknownFailure
	if reason == activeNoSecrets || reason == activeLoginFailed {
		kind = wifi.AuthenticationFailed
	}
	return &wifi.ConnectionError{Reason: kind, Err: fmt.Errorf("NetworkManager active connection reason %d", reason)}
}

func deviceReason(props properties) uint32 {
	value := props["StateReason"].Value()
	if value == nil {
		return 0
	}
	var reason struct{ State, Reason uint32 }
	// D-Bus decodes an untyped struct in a Variant as []any.
	if err := dbus.Store([]any{value}, &reason); err != nil {
		return 0
	}
	return reason.Reason
}

// Status reports the currently active link, not a saved profile or an inferred
// Internet connectivity result. An IPv6-only connection has an empty IPv4Address.
func (b *Backend) Status(ctx context.Context) (wifi.Status, error) {
	ctx, cancel := b.withContext(ctx, 10*time.Second)
	defer cancel()
	status := wifi.Status{State: wifi.Disconnected, Failure: wifi.UnknownFailure}
	device, err := b.getAll(ctx, b.device, deviceIF)
	if err != nil {
		return status, err
	}
	state, ok := value[uint32](device, "State")
	if !ok {
		return status, errors.New("NetworkManager device state is unavailable")
	}
	switch {
	case state == deviceActivated:
		status.State = wifi.Connected
	case state == deviceFailed:
		status.State, status.Failure = wifi.ConnectionFailed, reasonForDevice(deviceReason(device))
	case state >= devicePrepare && state < deviceActivated:
		status.State = wifi.Connecting
	}
	if status.State != wifi.Connected && status.State != wifi.Connecting {
		return status, nil
	}

	path, err := get[dbus.ObjectPath](b, ctx, b.device, wirelessIF, "ActiveAccessPoint")
	if err != nil {
		return status, err
	}
	if objectExists(path) {
		ap, err := b.readAccessPoint(ctx, path)
		if err != nil && !isMissing(err) {
			return status, err
		}
		if err == nil {
			status.SSID, status.BSSID = ap.SSID, ap.BSSID
			status.Channel, status.AuthMode = int32(ap.Channel), ap.AuthMode
		}
	}
	if config, _ := value[dbus.ObjectPath](device, "Ip4Config"); objectExists(config) {
		addrs, err := get[[]properties](b, ctx, config, ip4ConfigIF, "AddressData")
		if err != nil && !isMissing(err) {
			return status, err
		}
		for _, props := range addrs {
			candidate, _ := value[string](props, "address")
			if address, err := netip.ParseAddr(candidate); err == nil && address.Is4() {
				status.IPv4Address = address.String()
				break
			}
		}
	}
	return status, nil
}
