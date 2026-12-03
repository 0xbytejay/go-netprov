# Hardware validation record

Tests used a Linux ARM64 device with BlueZ, NetworkManager, and a system D-Bus.
A separate client used Bleak. Provisioning messages and cryptographic operations
came directly from the unmodified Espressif `esp_prov` Python client.

## BLE over the air

The client established real Bluetooth connections to the device and discovered the
five standard endpoints through their GATT `0x2901` descriptors. Endpoint
discovery did not rely on characteristic UUIDs. Protocol version discovery,
security negotiation, network scans, Set/Apply, and Connected status queries
passed with both Security 1 and Security 2.

Measured Security 2 values:

| Item | Bytes |
| --- | ---: |
| Negotiated ATT MTU | 185 |
| Initial handshake request | 407 |
| Initial handshake response | 416 |

The handshake messages exceeded a single ATT packet's capacity and used actual
long-write and long-read procedures. The official client accepted the final SRP
proof and subsequent AES-GCM traffic. Security 2 advertises `sec_patch_ver=1`.
A device-side `btmon` monitor retained only operation names and lengths. Across
four handshakes, it recorded 12 Prepare Write requests, 4 Execute Write requests,
8 Read Blob requests, and their corresponding responses. Each long write carried
`180 + 180 + 47 = 407` bytes. Each long read returned
`184 + 184 + 48 = 416` bytes.

Additional tests passed for both Security 1 and Security 2: incorrect Wi-Fi
passwords, recovery, Reset/Reprov, disconnection and reconnection, rejection of
incorrect security credentials during the proof write, and successful
reconnection after that rejection. Handshakes after reconnection used fresh
random material.

BLE provisioning used the public mock network in `example/mock-backend` and did
not switch the device's real Wi-Fi connection. The returned `192.0.2.10` is a
simulated connection result, not an address obtained through DHCP on the device.

## NetworkManager on the device

Separate tests called the real NetworkManager D-Bus backend on the same device
and verified:

- Network scans and current connection status.
- Successful connection using the original network credentials, creating a
  profile marked as owned by this library.
- Reuse of the same profile path and UUID on a subsequent connection.
- Reset removing only library-owned profiles while preserving all original
  profiles.
- Restoration of the original connection, with the same SSID and IPv4 address
  as before the test.

The original credentials were read only into memory on the device. They were not
included in test reports or transferred to the client. The BLE mock-backend tests
and real NetworkManager tests were performed separately. An end-to-end BLE
provisioning flow that changes a real Wi-Fi connection has not been validated.

## Software checks

- `go test -race ./...` and `go vet ./...` on Mac and Linux.
- BlueZ registration, descriptors, per-connection reads and writes,
  disconnection, and error handling on an isolated D-Bus instance.
- Full stdin/JSON interoperability tests with the official client for
  Security 0, 1, and 2, including incorrect credentials, Wi-Fi failure reasons,
  recovery, and Reset/Reprov.
- SHA-256 verification of all nine original protobuf files and reproducibility
  checks for the generated code.
- Matching SHA-256 hashes for all four ARM64 example binaries built from the
  local source on Mac and Linux. The binaries running on the device matched
  those hashes as well.

Detailed local reports are kept in `test-results/`, which is excluded from Git.
See the [upstream protocol test
instructions](../scripts/README-upstream-tests.md) and [BLE test
instructions](../scripts/README-ble-tests.md) to reproduce the respective tests.
