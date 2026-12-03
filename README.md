<p align="center">
  <img src="logo.svg" width="640" height="128" alt="GoNetProv — BLE Wi-Fi provisioning for Linux">
</p>

<p align="center"><strong>ESP-IDF-compatible BLE Wi-Fi provisioning for Linux, written in Go.</strong></p>

GoNetProv implements the device side of Espressif Unified Provisioning. A phone
establishes a protocomm session over BLE, scans for networks, sends Wi-Fi
credentials, and checks the connection result. Network operations use
NetworkManager's system D-Bus API; BLE uses BlueZ through a Linux adaptation of
TinyGo Bluetooth.

Build with the standard Go compiler and `CGO_ENABLED=0`. BlueZ, NetworkManager,
and a system D-Bus are runtime requirements. This is an initial implementation;
the public API may change.

## Features

- BLE GATT transport with named `0x2901` descriptors, long writes, long reads,
  per-connection responses, and disconnect cleanup.
- Standard `proto-ver`, `prov-session`, `prov-scan`, `prov-config`, and
  `prov-ctrl` endpoints.
- Security 0; Security 1 with X25519, AES-CTR, and proof of possession; Security 2
  with SRP-6a and AES-GCM (`sec_patch_ver=1`).
- Wi-Fi scanning, asynchronous activation, status and failure reporting, and
  reset of profiles owned by this library.
- Custom session-protected endpoints, events, operation deadlines, and session
  limits.
- A NetworkManager backend and a deterministic mock backend.

SoftAP, Thread provisioning, enterprise Wi-Fi EAP configuration, and the full
ESP-IDF C API are outside the current implementation. The wire format follows
[Espressif Unified Provisioning](https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/provisioning/provisioning.html)
and [network_provisioning](https://github.com/espressif/idf-extra-components/tree/master/network_provisioning).
The original protobuf schemas are unchanged; pinned revisions and SHA-256 hashes
are recorded in [protocol/sources.json](protocol/sources.json).

## Requirements

- Go **1.25 or later**; Linux ARM64 or AMD64 for the BLE server.
- BlueZ, NetworkManager, and a system D-Bus.
- A Bluetooth controller that supports connectable BLE peripheral advertising.
- Permission to register GATT services and control the selected network device.

Run on the device host. A container's private D-Bus does not automatically expose
host Bluetooth or network services. The examples can run as root; a dedicated
service account needs the corresponding D-Bus and Polkit permissions.

On Debian:

```sh
sudo apt update
sudo apt install bluez network-manager dbus
sudo systemctl enable --now bluetooth NetworkManager
```

## Build the examples

```sh
git clone https://github.com/0xbytejay/go-netprov.git
cd go-netprov
go mod download
./scripts/build-examples.sh
```

The script builds Linux ARM64 executables in `output/bin/`, without a C cross
compiler. Use `GOARCH=amd64 ./scripts/build-examples.sh` for Linux AMD64.
All examples belong to the root Go module and use the checked-out library. The
script checks the module directory and disables an external Go workspace.

| Example | Executable | Purpose |
| --- | --- | --- |
| `example/mock-backend` | `mock-backend-linux-arm64` | Real BLE with simulated Wi-Fi for client interoperability tests |
| `example/ble-provisioning` | `ble-provisioning-linux-arm64` | Real BLE and NetworkManager Wi-Fi provisioning |
| `example/custom-endpoint` | `custom-endpoint-linux-arm64` | Provisioning with a protected `custom-data` JSON endpoint |
| `example/network-status` | `network-status-linux-arm64` | Read-only NetworkManager status; supports `--scan` |

Copy the appropriate executable to the Linux device and run the following
commands there.

## Try simulated Wi-Fi

```sh
sudo env NETPROV_POP='choose-a-device-specific-pop' \
  ./output/bin/mock-backend-linux-arm64 --name PROV_GONETPROV
```

In an ESP-IDF-compatible provisioning app, select BLE and Security 1, connect to
`PROV_GONETPROV`, and enter the same proof of possession (PoP). The mock network
is `GoNetProv-Demo` with password `test-password`. Its reported address,
`192.0.2.10`, is synthetic. The mock backend does not change the device's network.

The app's PoP or provisioning PIN is the value of `NETPROV_POP`. It is separate
from the Wi-Fi password. The BLE transport does not require OS-level Bluetooth
pairing or configure a numeric pairing PIN.

## Provision a real network

```sh
sudo env NETPROV_POP='choose-a-device-specific-pop' \
  ./output/bin/ble-provisioning-linux-arm64 \
  --interface wlan0 --adapter hci0 --name PROV_GONETPROV
```

Send the target Wi-Fi SSID and password from the provisioning app. This changes
the selected Wi-Fi interface's connection, so keep a USB or wired management
connection available during development. NetworkManager saves the resulting
profile across reboots. The backend updates only its own marked profiles and
preserves existing user profiles.

Press Ctrl-C to unregister the GATT service and stop advertising. Add
`--stop-after-provisioned` to stop five seconds after successful activation,
allowing the client to retrieve the result. Otherwise the server keeps running.

For Security 2:

```sh
sudo env NETPROV_USERNAME='device-user' NETPROV_PASSWORD='choose-a-device-password' \
  ./output/bin/ble-provisioning-linux-arm64 --security 2
```

The client must support `sec_patch_ver=1` and use the same device username and
password. Prefer environment variables over command-line arguments for
credentials. Run an example with `--help` to see all options.

## Use as a library

```sh
go get github.com/0xbytejay/go-netprov
```

The transport's Linux-only TinyGo Bluetooth adaptation is included in this
module under `internal/bluetooth`. It adds characteristic descriptors and
connection-aware GATT handlers to the pinned upstream source. Consumers do not
need a dependency `replace` directive or a separate fork checkout. Source
provenance, licenses, and the patch are documented in
[internal/bluetooth/UPSTREAM.md](internal/bluetooth/UPSTREAM.md).

The core manager accepts a `wifi.Backend` and exposes transport-independent
request/response endpoints:

```go
package app

import (
    "context"
    "time"

    netprov "github.com/0xbytejay/go-netprov"
    "github.com/0xbytejay/go-netprov/networkmanager"
    "github.com/0xbytejay/go-netprov/security"
    "github.com/0xbytejay/go-netprov/transport/ble"
)

func Provision(ctx context.Context, pop string) error {
    backend, err := networkmanager.Open(ctx, networkmanager.Options{Interface: "wlan0"})
    if err != nil { return err }
    defer backend.Close()

    manager, err := netprov.New(netprov.Config{
        Backend: backend,
        Security: security.Config{
            Version: security.Version1,
            ProofOfPossession: pop,
        },
    })
    if err != nil { return err }
    defer manager.Close()

    var endpoints []ble.Endpoint
    for _, ep := range manager.Endpoints() {
        endpoints = append(endpoints, ble.Endpoint{Name: ep.Name, UUID: ep.UUID})
    }
    server, err := ble.New(ble.Config{
        DeviceName: "PROV_GONETPROV",
        Endpoints: endpoints,
        Handler: manager,
        RequestTimeout: 45 * time.Second,
    })
    if err != nil { return err }
    defer server.Close()
    return server.Run(ctx)
}
```

See [internal/exampleapp/run.go](internal/exampleapp/run.go) for signal handling,
events, and command-line setup. Cancel the context to stop serving.

Implement `wifi.Backend` to replace NetworkManager. Its `Connect` method must
wait for actual activation or failure; the manager calls it in the background
and acknowledges the client's Apply request immediately. Implement the optional
`wifi.Resetter` interface to support reset. Register custom handlers with
`Config.CustomEndpoints`; handlers must honor context cancellation.

Security 2 supports a precomputed salt and verifier through
`security.GenerateVerifier`, so the device can retain the verifier instead of
the plaintext device password. See [security/README.md](security/README.md).
Security 0 requires explicit `AllowInsecure`; Security 1 without PoP requires
`AllowNoPoP`. Security 1 retains the official protocol's lack of a business-data
MAC. Use Security 2 when authenticated encryption is required.

## Development and validation

```sh
go test -race ./...
go vet ./...
# Linux: isolated D-Bus integration tests for the BlueZ adaptation
go test -race ./internal/bluetooth -run GoNetProv -v
```

Tests cover security sessions, protobuf messages, credential and response
isolation, cancellation, concurrency, scan boundaries, NetworkManager state
transitions, and BlueZ registration and cleanup.

[Hardware validation](doc/testing.md) records over-the-air BLE tests on Linux
ARM64 and separate real NetworkManager tests. See the [BLE test guide](scripts/README-ble-tests.md)
to repeat the on-air workflow with an independent client. Its default mode uses
only the mock network.

Full protocol interoperability tests import unmodified Espressif Python clients.
Prepare ESP-IDF, `network_provisioning`, and a Python virtual environment with
`cryptography` and `protobuf`, then run:

```sh
IDF_PATH=/path/to/esp-idf \
ESP_PROV_ROOT=/path/to/network_provisioning/tool/esp_prov \
/path/to/test-venv/bin/python scripts/test-upstream.py --race
```

This exercises all three security schemes, scanning, provisioning, failure
reporting, and reset. See the [interoperability guide](scripts/README-upstream-tests.md).
Python is a test dependency, not a requirement for the device executable.

Generated Go protobuf bindings are included. Normal builds do not need `protoc`.
To regenerate them, install `protoc` and run:

```sh
./scripts/generate-proto.sh
```

The script pins `protoc-gen-go v1.36.10` and has been validated with
`protoc 3.21.12`. Build outputs, local tools, hardware reports, environment files,
and Python caches are ignored by Git.

## License

Project code is licensed under [Apache-2.0](LICENSE). Upstream attribution is in
[NOTICE](NOTICE). The internal TinyGo Bluetooth adaptation retains its original
BSD license and the license for its Nordic UUID definitions.
