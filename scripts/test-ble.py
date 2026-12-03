#!/usr/bin/env python3
"""Official Espressif clients over real BLE; mock Wi-Fi fixtures by default.

stdout is a metadata-only JSON report. Never logs packets or credentials.
The operator runs this script; importing it or requesting --help opens no BLE.
"""
import argparse
import asyncio
from contextlib import redirect_stdout
import importlib.metadata
import importlib.util
import io
import json
import logging
import os
from pathlib import Path
import sys
import time

sys.dont_write_bytecode = True
# Bleak debug logging includes raw characteristic values; suppress it even if
# BLEAK_LOGGING was inherited from a developer's shell.
logging.disable(logging.CRITICAL)

REQUIRED = {"proto-ver", "prov-session", "prov-scan", "prov-config", "prov-ctrl"}
USER_DESCRIPTION = "00002901-0000-1000-8000-00805f9b34fb"


class TestFailure(RuntimeError):
    pass


def check(condition, message):
    if not condition:
        raise TestFailure(message)


def load_helpers():
    path = Path(__file__).with_name("test-upstream.py")
    spec = importlib.util.spec_from_file_location("upstream_test_helpers", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


async def discover_endpoints(client, service_uuid=None):
    """Read every 0x2901 in candidate services; never derive endpoint UUIDs."""
    candidates = []
    for service in client.services:
        if service_uuid and service.uuid.lower() != service_uuid.lower():
            continue
        endpoints, metadata, failures = {}, {}, 0
        for characteristic in service.characteristics:
            for descriptor in characteristic.descriptors:
                if descriptor.uuid.lower() != USER_DESCRIPTION:
                    continue
                try:
                    raw = await client.read_gatt_descriptor(descriptor.handle, use_cached=False)
                    name = bytes(raw).decode("utf-8").rstrip("\x00")
                except Exception:
                    failures += 1
                    continue
                check(name not in endpoints, "duplicate characteristic user description")
                endpoints[name] = characteristic
                metadata[name] = {"uuid": characteristic.uuid, "handle": characteristic.handle,
                                  "description_handle": descriptor.handle}
        if REQUIRED.issubset(endpoints):
            check(failures == 0, "could not read all endpoint descriptions")
            for name in REQUIRED:
                props = endpoints[name].properties
                check("read" in props and "write" in props, "endpoint lacks Read/Write With Response")
            candidates.append((service.uuid, endpoints, metadata))
    check(len(candidates) == 1, "expected one service exposing all five named endpoints via 0x2901")
    return candidates[0]


class BLEPeer:
    def __init__(self, client, endpoints, proto):
        self.client, self.endpoints, self.proto = client, endpoints, proto
        self.metrics = {}
        self.handshake = []
        self.server_material = None
        self.last_command = None
        self.failed_phase = None

    async def send_data(self, endpoint, data):
        if isinstance(data, str):
            data = data.encode("latin-1")
        check(endpoint in self.endpoints, "unknown BLE endpoint")
        check(0 < len(data) <= 512, "request exceeds the GATT attribute limit")
        if endpoint == "prov-session":
            request = self.proto.session_pb2.SessionData()
            request.ParseFromString(data)
            version = request.sec_ver
            payload = request.sec2 if version == 2 else request.sec1
            self.last_command = int(payload.msg)
            if version == 2 and payload.HasField("sc0"):
                self.handshake.append({"client_public_key_length": len(payload.sc0.client_pubkey)})
        metric = self.metrics.setdefault(endpoint, {"calls": 0, "max_request_length": 0, "max_response_length": 0})
        metric["max_request_length"] = max(metric["max_request_length"], len(data))
        try:
            await self.client.write_gatt_char(self.endpoints[endpoint], data, response=True)
        except Exception as error:
            self.failed_phase = "write"
            raise TestFailure("BLE Write With Response rejected at " + endpoint) from None
        try:
            response = bytes(await self.client.read_gatt_char(self.endpoints[endpoint], use_cached=False))
        except Exception:
            self.failed_phase = "read"
            raise TestFailure("BLE Read failed at " + endpoint) from None
        check(len(response) <= 512, "response exceeds the GATT attribute limit")
        metric["calls"] += 1
        metric["max_response_length"] = max(metric["max_response_length"], len(response))
        if endpoint == "prov-session":
            packet = self.proto.session_pb2.SessionData()
            packet.ParseFromString(response)
            if packet.sec_ver == 2:
                if packet.sec2.HasField("sr0"):
                    self.handshake.append({"server_public_key_length": len(packet.sec2.sr0.device_pubkey)})
                if packet.sec2.HasField("sr1"):
                    self.server_material = bytes(packet.sec2.sr1.device_nonce)
            elif packet.sec_ver == 1 and packet.sec1.HasField("sr0"):
                self.server_material = bytes(packet.sec1.sr0.device_pubkey) + bytes(packet.sec1.sr0.device_random)
        return response.decode("latin-1")


async def metadata_and_session(peer, args, esp, helpers, wrong=False):
    metadata = json.loads(await esp.get_version(peer))
    check("gonetprov" in metadata, "target does not identify itself as GoNetProv")
    check(metadata["prov"]["sec_ver"] == args.security, "target security version differs from --security")
    check(await esp.has_capability(peer, "wifi_scan"), "target lacks wifi_scan")
    patch = await esp.get_sec_patch_ver(peer)
    if args.security == 2:
        check(patch == 1, "Security 2 requires sec_patch_ver=1")
    pop = args.pop if not wrong else args.pop + "-incorrect"
    password = args.password if not wrong else args.password + "-incorrect"
    security = helpers.ObservedSecurity(esp.get_security(
        args.security, patch, args.username, password, pop=pop, verbose=False))
    check(await esp.establish_session(peer, security), "official BLE handshake did not complete")
    if args.security == 2:
        check(any(item.get("client_public_key_length") == 384 for item in peer.handshake), "Security 2 client key was not 384 bytes; rerun to exercise the required width")
        check(any(item.get("server_public_key_length") == 384 for item in peer.handshake), "Security 2 server key was not 384 bytes; rerun to exercise the required width")
        metric = peer.metrics["prov-session"]
        check(metric["max_request_length"] > peer.client.mtu_size - 3, "link MTU did not exercise a long Security 2 write")
        check(metric["max_response_length"] > peer.client.mtu_size - 1, "link MTU did not exercise a long Security 2 read")
    return security, metadata


async def provision(peer, args, esp, prov, proto, helpers, security):
    points = await esp.scan_wifi_APs("ble", peer, security)
    check(isinstance(points, list), "official Wi-Fi scan failed")
    if args.mode == "mock":
        fixture = [point for point in points if point["ssid"] == "GoNetProv-Demo" and
                   point["bssid"].lower() == "020000000001" and point["channel"] == 6]
        check(len(fixture) == 1, "mock fixture fingerprint missing; no Wi-Fi configuration was sent")
    else:
        check(any(point["ssid"] == args.ssid for point in points), "requested real SSID was not found; no configuration was sent")
    results = []
    cases = [("connect", args.ssid, args.wifi_password, "connected", None)]
    if args.mode == "mock":
        cases += [("wrong-wifi-password", "GoNetProv-Demo", "incorrect-fixture-password", "failed", proto.network_constants_pb2.AuthError),
                  ("recovery", "GoNetProv-Demo", args.wifi_password, "connected", None)]
    for name, ssid, password, expected, reason in cases:
        check(await esp.send_wifi_config(peer, security, ssid, password), "official SetWifiConfig failed")
        check(await esp.apply_wifi_config(peer, security), "official ApplyWifiConfig failed")
        payload, states = await helpers.wait_status(esp, proto, peer, security, expected)
        if reason is not None:
            check(payload.HasField("wifi_fail_reason") and payload.wifi_fail_reason == reason, "wrong Wi-Fi failure reason")
        else:
            check(payload.HasField("wifi_connected"), "connected status lacks details")
            if args.mode == "mock":
                check(payload.wifi_connected.ip4_addr == "192.0.2.10", "target did not report the mock IPv4 address")
        results.append({"case": name, "states": states, "failure_reason": reason})
    if args.mode == "mock":
        for name, builder, parser in [("reset", prov.ctrl_reset_request, prov.ctrl_reset_response),
                                      ("reprov", prov.ctrl_reprov_request, prov.ctrl_reprov_response)]:
            parser(security, await peer.send_data("prov-ctrl", builder("wifi", security)))
            state, _ = await helpers.get_status(esp, proto, peer, security)
            check(state == "disconnected", "control did not reset mock Wi-Fi state")
            results.append({"case": name, "state": state})
    return results


async def run(args, report):
    from bleak import BleakClient, BleakScanner
    helpers = load_helpers()
    esp, prov, proto = helpers.load_official(args.idf_path, args.esp_prov_root)
    report["sources"] = helpers.source_metadata(args.idf_path, args.esp_prov_root)
    target = args.address
    if not target:
        target = await BleakScanner.find_device_by_name(args.name, timeout=args.timeout)
        check(target is not None, "BLE advertisement with the requested name was not found")
    previous_material = None
    for label in ("workflow", "reconnect", "wrong-authentication", "reconnect-after-rejection"):
        connection = {"case": label, "passed": False}
        report["connections"].append(connection)
        async with BleakClient(target, timeout=args.timeout) as client:
            service_uuid, endpoints, mapping = await discover_endpoints(client, args.service_uuid)
            connection.update({"mtu": client.mtu_size, "service_uuid": service_uuid, "endpoints": mapping})
            peer = BLEPeer(client, endpoints, proto)
            try:
                if label == "wrong-authentication":
                    rejected = False
                    try:
                        await metadata_and_session(peer, args, esp, helpers, wrong=True)
                    except RuntimeError:
                        # Reject only the client-proof write after a successful
                        # challenge read; RF/discovery failures do not count.
                        rejected = (peer.failed_phase == "write" and peer.last_command == 2 and
                                    peer.metrics.get("prov-session", {}).get("calls", 0) == 1)
                    check(rejected, "wrong credentials were not rejected specifically at client proof")
                    check(client.is_connected, "link dropped before authentication rejection could be verified")
                    connection["rejected_at"] = "client-proof-write"
                else:
                    security, metadata = await metadata_and_session(peer, args, esp, helpers)
                    connection["advertised_security"] = metadata["prov"]["sec_ver"]
                    connection["sec_patch_ver"] = metadata["prov"].get("sec_patch_ver", 0)
                    if previous_material is not None:
                        check(peer.server_material != previous_material, "reconnect reused server handshake material")
                        connection["fresh_server_material"] = True
                    previous_material = peer.server_material
                    if label == "workflow":
                        connection["workflow"] = await provision(peer, args, esp, prov, proto, helpers, security)
                    else:
                        state, _ = await helpers.get_status(esp, proto, peer, security)
                        check(state == ("disconnected" if args.mode == "mock" else "connected"), "reconnected session reported unexpected Wi-Fi state")
                        connection["wifi_state"] = state
                connection["passed"] = True
            finally:
                connection["endpoint_lengths"] = peer.metrics
                connection["handshake_lengths"] = peer.handshake
        print("PASS " + label, file=sys.stderr)
        # Let the peripheral deliver the disconnect event before the next link.
        await asyncio.sleep(0.3)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", default="PROV_NETPROV_TEST")
    parser.add_argument("--address", help="known BLE address/macOS opaque identifier; skips name discovery")
    parser.add_argument("--service-uuid", help="optional service filter; endpoint mapping always uses 0x2901")
    parser.add_argument("--security", type=int, choices=(1, 2), default=1)
    parser.add_argument("--pop", default=os.environ.get("GONETPROV_POP", "test-pop"))
    parser.add_argument("--username", default=os.environ.get("GONETPROV_SEC2_USERNAME", "test-user"))
    parser.add_argument("--password", default=os.environ.get("GONETPROV_SEC2_PASSWORD", "test-password"))
    parser.add_argument("--mode", choices=("mock", "real"), default="mock")
    parser.add_argument("--ssid", default="GoNetProv-Demo")
    parser.add_argument("--wifi-password", default=None)
    parser.add_argument("--idf-path", type=Path, default=os.environ.get("IDF_PATH"))
    parser.add_argument("--esp-prov-root", type=Path, default=os.environ.get("ESP_PROV_ROOT"))
    parser.add_argument("--timeout", type=float, default=20)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if not args.idf_path or not args.esp_prov_root:
        parser.error("set IDF_PATH and ESP_PROV_ROOT or pass their flags")
    args.idf_path, args.esp_prov_root = Path(args.idf_path).resolve(), Path(args.esp_prov_root).resolve()
    if args.mode == "mock":
        if args.ssid != "GoNetProv-Demo" or args.wifi_password not in (None, "test-password"):
            parser.error("mock mode only permits the public GoNetProv-Demo test fixture")
        args.wifi_password = "test-password"
    else:
        args.wifi_password = args.wifi_password if args.wifi_password is not None else os.environ.get("GONETPROV_WIFI_PASSWORD")
        if not args.ssid or args.wifi_password is None:
            parser.error("real mode needs --ssid and --wifi-password or GONETPROV_WIFI_PASSWORD")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    report = {"passed": False, "transport": "ble-write-with-response-then-read", "mode": args.mode,
              "security": args.security, "python": sys.version.split()[0], "connections": [],
              "dependencies": {name: importlib.metadata.version(name) for name in ("bleak", "cryptography", "protobuf")}}
    try:
        # Original helpers print states. Keep their output away from reports;
        # their verbose cryptographic logging is always disabled.
        with redirect_stdout(io.StringIO()):
            asyncio.run(run(args, report))
        report["passed"] = True
    except Exception as error:
        report["error"] = {"type": type(error).__name__, "message": str(error) if isinstance(error, TestFailure) else "BLE/client test failed"}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(report, indent=2) + "\n"
    args.report.write_text(serialized)
    sys.stdout.write(serialized)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
