# Full Interoperability Tests with the Official Client

`test-upstream.py` imports the unmodified Espressif `esp_prov.py`, `security/`,
`prov/`, and official generated Python protobuf modules. It replaces only the
transport with JSON over standard input and output. The peer is this
repository's `internal/testserver`, which runs the actual Go Manager with an
in-memory mock Wi-Fi backend. The tests do not access Bluetooth, USB, or network
connections, and do not change the host's wireless configuration.

Go and a Python 3 test environment are required. The Python dependencies are
`cryptography` and `protobuf`. Validation used Python 3.13.16, cryptography
46.0.5, and protobuf 6.33.5:

```sh
python3 -m venv /tmp/go-netprov-test-python
/tmp/go-netprov-test-python/bin/python -m pip install \
  cryptography==46.0.5 protobuf==6.33.5

IDF_PATH=/path/to/esp-idf \
ESP_PROV_ROOT=/path/to/network_provisioning/tool/esp_prov \
/tmp/go-netprov-test-python/bin/python scripts/test-upstream.py --race
```

`IDF_PATH` must contain the five protobuf modules under
`components/protocomm/python/`. `ESP_PROV_ROOT` must directly contain
`esp_prov.py`, `security/`, `prov/`, and `proto/`. Its parent
network_provisioning component must also retain the four network protobuf
modules under `python/`. Client cryptography, request construction, and response
parsing all come from these original files. The script does not reimplement the
protocol. An observation proxy captures responses after the official client
decrypts them, allowing checks of fields such as failure reasons that its
high-level API does not return.

By default, the script builds a temporary testserver from the current source
and tests Security 0, 1, and 2. `--race` enables Go's race detector. To use an
existing binary, pass `--testserver /path/to/testserver`. Use `--security 2` to
test one scheme, and `--report /tmp/upstream-result.json` to save the report.
Progress goes to stderr, stdout contains JSON, and a failed test produces a
nonzero exit status.

Coverage includes:

- `proto-ver` version, capabilities, security version, and Security 2 patch 1.
- Rejection of configuration requests without a session, and official handshakes
  for all three security schemes.
- Blocking and nonblocking scan start/status/result operations and end-of-list
  pagination.
- Set/Apply/GetStatus, successful connections, incorrect Wi-Fi passwords,
  missing networks, and recovery after a failed connection.
- Failure-reason oneof presence and values, connection details, Reset, and Reprov.
- Incorrect Security 1 PoP, incorrect Security 2 passwords, and removal of
  sessions after failed authentication.

SSIDs and passwords are public synthetic fixtures from `internal/testserver`
and the mock backend. No real wireless credentials are read. The report records
absolute paths and SHA-256 hashes of the official source files for
reproducibility. These tests validate the full wire protocol between the Manager
and the official client. BLE fragmentation, radio behavior, and the system
NetworkManager backend require separate validation.
