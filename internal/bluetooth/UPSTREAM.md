# TinyGo Bluetooth on Linux

This package uses the Linux BlueZ source and tests from
[TinyGo Bluetooth v0.17.0](https://github.com/tinygo-org/bluetooth/tree/77493f1d25e987bde73a0df12321ea9899091ea9),
commit `77493f1d25e987bde73a0df12321ea9899091ea9`. The upstream Go module
checksum is `h1:jB93QDKgjw7jLarR/3hrzm1aIgpyzqTQye7QuLJ4BSY=`. The TinyGo
Authors' BSD 3-Clause license is in [LICENSE](LICENSE). The generated
service and characteristic UUID tables use
[Nordic Semiconductor's Bluetooth Numbers Database](https://github.com/NordicSemiconductor/bluetooth-numbers-database/tree/90cfdc83d721af081ba6be9b807a059a9c6b79bf),
whose license is in [LICENSE-NORDIC-UUIDS](LICENSE-NORDIC-UUIDS).

[upstream.patch](upstream.patch) records the BlueZ changes against that
TinyGo release. Apply it with `patch -p1` from the root of an unmodified
copy of the upstream module. The vendored selection follows `go list` for
Linux with CGO disabled, including the `ble` value types and the `bledebug`
variant. The local source adds Linux build constraints and uses import
paths under GoNetProv. It is compiled as part of the GoNetProv module.

- Dynamic GATT callbacks receive the peer object path, offset, MTU, link,
  and write metadata. They return explicit ATT errors. The callbacks accept
  requests from the BlueZ bus name captured when the service registered.
- The BlueZ backend exports static characteristic descriptors and handles
  read offsets. It uses per-peer callbacks for dynamic value reads.
- Connection monitoring tracks disconnection and device removal by object
  path. It ends when the bus disconnects or BlueZ restarts.
- Advertising supports the connectable peripheral type. The adapter uses a
  private D-Bus connection and releases it during reset.

On Linux, run the BlueZ integration tests with:

```sh
go test -race ./internal/bluetooth -run GoNetProv -v
```

The integration test starts an isolated D-Bus daemon and simulates BlueZ. It
skips when `dbus-daemon` is unavailable. Neither the integration test nor the
remaining unit tests needs a Bluetooth adapter.
