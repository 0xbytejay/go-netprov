# BLE transport

This package registers an Espressif protocomm-compatible GATT service through the Linux-only TinyGo Bluetooth adaptation in `internal/bluetooth`, on a host running BlueZ. It uses the standard Go compiler and does not invoke `bluetoothctl` or other subprocesses.

```go
srv, err := ble.New(ble.Config{
    DeviceName: "GoNetProv",
    Handler: handler,
})
if err != nil { return err }
defer srv.Close()
return srv.Run(ctx)
```

`Handler.Handle(ctx, sessionID, endpoint, request)` receives a complete request and returns a complete response. `Handler.CloseSession(sessionID)` cleans up the corresponding security session on disconnection, failure, or shutdown. Requests across all endpoints on one connection are serialized. Different clients can run concurrently. Handlers must honor `ctx` cancellation and must not log passwords or session keys from requests or responses.

The default service UUID is `1775244d-6b43-439b-877c-060f2d9bed07`.

| Endpoint | Characteristic UUID prefix | 0x2901 descriptor value |
| --- | --- | --- |
| Control | `1775ff4f` | `prov-ctrl` |
| Scan | `1775ff50` | `prov-scan` |
| Session | `1775ff51` | `prov-session` |
| Network configuration | `1775ff52` | `prov-config` |
| Protocol version | `1775ff53` | `proto-ver` |

Every characteristic UUID uses the suffix `-6b43-439b-877c-060f2d9bed07`. Clients discover endpoint names through the readable Characteristic User Description (`0x2901`) descriptors, without hardcoding characteristic UUIDs in the mobile application.

Clients issue Write With Response followed by Read or Read Blob. The official Android and iOS provisioning clients use this sequence for `proto-ver` as well. Responses are stored separately for each client, connection instance, and endpoint. They are excluded from the shared BlueZ `Value` property, so another client cannot read a previous client's response. Disconnection clears responses and destroys the security session. Reconnection creates a new session ID.

When a request exceeds the negotiated MTU, BlueZ manages the per-connection ATT Prepare/Execute Write queue, cancellation, and contiguous fragment assembly. The handler receives the complete request after Execute Write. A `prepare-authorize` callback does not execute the application request. Separate ordinary Write requests are not treated as application fragments or concatenated. Requests must start at offset zero. The default maximum is the 512-byte GATT attribute limit. Read Blob uses absolute offsets and returns at most `MTU-1` bytes per read. Long reads retain a snapshot, repeated reads are idempotent, and a read exactly at the end returns an empty value.

The host must provide BlueZ `GattManager1`, `LEAdvertisingManager1`, and a controller capable of peripheral advertising. Run as root or grant the service account the required system bus permissions. Deploying on the host is recommended. An LXC container's own system bus cannot directly manage the host's Bluetooth service. Canceling the context or calling `Close()` unregisters the service, stops advertising, and closes the instance's D-Bus connection. `Run` returns an error if BlueZ restarts or the system bus disconnects. The caller should create a new instance according to its restart policy.

See the [TinyGo adaptation notes](../../internal/bluetooth/UPSTREAM.md) for the upstream source, local extensions, and verification steps. These tests do not access Bluetooth hardware:

```sh
go test -race ./transport/ble
# Run on Linux. The D-Bus integration test uses an isolated dbus-daemon.
go test -race ./internal/bluetooth -run GoNetProv -v
```

Protocol references:

- ESP-IDF `components/protocomm/src/transports/protocomm_ble.c` for characteristic UUIDs, `0x2901` descriptors, and the Write-to-Read sequence.
- `network_provisioning/src/scheme_ble.c` for the default service UUID.
- The [BlueZ GATT API](https://github.com/bluez/bluez/blob/master/doc/org.bluez.GattCharacteristic.rst) and [long-write queue implementation](https://github.com/bluez/bluez/blob/master/src/shared/gatt-server.c).
