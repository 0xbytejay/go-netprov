# Official Client Tests over Real BLE

This script runs the unmodified official `esp_prov` security and provisioning
code over real BLE using Bleak. Each exchange uses Write With Response followed
by Read to retrieve the complete response. It reads the GATT service's
`0x2901` descriptors and maps endpoints by their descriptions, without deriving
or hardcoding characteristic UUIDs.

The default mode uses only the board's mock Wi-Fi backend. The scan must include
`GoNetProv-Demo` with BSSID `02:00:00:00:00:01` on channel 6, and the device must
provide GoNetProv version metadata. Wi-Fi configuration is not sent unless
these checks pass. The network password is the public fixture `test-password`.

On the Linux board, start the matching Security 1 fixture from the project root:

```sh
sudo env NETPROV_POP=test-pop \
  ./output/bin/mock-backend-linux-arm64 --name PROV_NETPROV_TEST
```

Run the client on the development host:

```sh
IDF_PATH=/path/to/esp-idf \
ESP_PROV_ROOT=/path/to/network_provisioning/tool/esp_prov \
/tmp/gonetprov-client-venv/bin/python scripts/test-ble.py \
  --name PROV_NETPROV_TEST --security 1 --report /tmp/ble-security1.json
```

If you use the root README's quickstart with a different advertised name and
your own PoP, set the client's `--name` to that name and `GONETPROV_POP` to the
same value as the board's `NETPROV_POP`.

The dependencies are Python 3, Bleak, cryptography, and protobuf. The validated
test environment uses Bleak 3.1.0, cryptography 51.0.0, and protobuf 7.36.2;
no downgrade is needed. `--address` accepts a previously discovered BLE address
or macOS opaque ID to skip discovery by name. Descriptors are still read again
on each connection.

Security 1 PoP defaults to `GONETPROV_POP`, or `test-pop` if it is unset.
For Security 2, pass `--security 2`. The username and password default to
`GONETPROV_SEC2_USERNAME` and `GONETPROV_SEC2_PASSWORD`, falling back to
`test-user` and `test-password`. They can also be supplied with `--pop`,
`--username`, and `--password`.

To test Security 2, stop the previous fixture and start this matching service
on the board:

```sh
sudo env NETPROV_USERNAME=test-user NETPROV_PASSWORD=test-password \
  ./output/bin/mock-backend-linux-arm64 --name PROV_NETPROV_TEST --security 2
```

Run the client command above with `--security 2` and
`--report /tmp/ble-security2.json`. Any client username or password overrides
must match the board's credentials.

Security 2 checks patch 1 and 384-byte client and server public keys. It also
requires the session request and response to exceed the current ATT MTU's
single-packet capacity, exercising long writes and long reads. If the negotiated
MTU is too large, or a rare minimal integer encoding is shorter than 384 bytes,
the script explicitly reports that the required long-message test conditions
were not met.

Each run performs the full workflow, disconnects and reconnects with a new
session, tests incorrect authentication credentials, then reconnects again.
The workflow includes scanning, Set/Apply/GetStatus, an incorrect Wi-Fi password,
connection recovery, and Reset/Reprov. Wi-Fi does not need to start disconnected;
an existing mock Connected state is supported.

Reconnection checks that the server's random handshake material has changed.
Incorrect credentials must be rejected at the proof write after the first
challenge has been received. A dropped connection does not count as a successful
authentication-rejection test.

The report contains only source hashes, MTU, descriptor mappings, maximum
request/response lengths per endpoint, states, and test results. It does not
store packet contents, keys, PoP, or passwords. Bleak logging that could expose
raw data is disabled. The script does not restart the board's service; the
operator must coordinate service security settings and test runs.

Testing a real network requires an explicit `--mode real --ssid ...`, with its
password supplied through `GONETPROV_WIFI_PASSWORD` or `--wifi-password`.
In real mode, the Wi-Fi workflow tests only a correct connection; the session
reconnection and authentication-rejection checks still run. It does not test an
incorrect Wi-Fi password or run Reset/Reprov. This mode changes the target
device's actual Wi-Fi connection, so enable it only when real provisioning is
intended. The default mock mode rejects other SSIDs and network passwords.
