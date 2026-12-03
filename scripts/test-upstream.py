#!/usr/bin/env python3
"""Run unmodified Espressif provisioning clients against Go's mock testserver.

Only the transport is replaced: no sockets, Bluetooth, USB, or real Wi-Fi are
used. stdout is a JSON report; short progress messages are written to stderr.
All credentials below are the public synthetic fixtures in internal/testserver.
"""
import argparse
import asyncio
import base64
from contextlib import redirect_stdout
import hashlib
import importlib.metadata
import importlib.util
import io
import json
import os
from pathlib import Path
import selectors
import subprocess
import sys
import tempfile
import time
import traceback
import types

# Keep the independently installed reference trees read-only, including caches.
sys.dont_write_bytecode = True


class TestFailure(RuntimeError):
    pass


class WireError(RuntimeError):
    pass


def check(condition, message):
    if not condition:
        raise TestFailure(message)


class JSONPeer:
    """Implements the official client's async send_data transport interface."""

    def __init__(self, binary, version, session="upstream-client"):
        self.binary = binary
        self.version = version
        self.session = session
        self.counts = {}

    def __enter__(self):
        self.stderr = tempfile.TemporaryFile()
        self.process = subprocess.Popen(
            [str(self.binary), "-security", str(self.version)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.stderr,
            text=True, encoding="utf-8", bufsize=1,
        )
        self.selector = selectors.DefaultSelector()
        self.selector.register(self.process.stdout, selectors.EVENT_READ)
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.process.stdin.close()
        try:
            self.process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=3)
        self.selector.close()
        self.process.stdout.close()
        self.stderr.seek(0)
        diagnostic = self.stderr.read(8192).decode("utf-8", errors="replace")
        self.stderr.close()
        if exc_type is None:
            check(self.process.returncode == 0,
                  f"mock testserver exited with code {self.process.returncode}: {diagnostic}")

    async def send_data(self, endpoint, data):
        if isinstance(data, str):
            data = data.encode("latin-1")
        request = {"session": self.session, "endpoint": endpoint,
                   "data": base64.b64encode(data).decode("ascii")}
        self.process.stdin.write(json.dumps(request) + "\n")
        self.process.stdin.flush()
        check(self.selector.select(timeout=8), "mock testserver timed out on " + endpoint)
        line = self.process.stdout.readline()
        check(line, "mock testserver exited before replying to " + endpoint)
        response = json.loads(line)
        self.counts[endpoint] = self.counts.get(endpoint, 0) + 1
        if response.get("error"):
            raise WireError(endpoint + ": " + response["error"])
        value = response.get("data")
        check(isinstance(value, str), "mock testserver omitted response data")
        return base64.b64decode(value, validate=True).decode("latin-1")


class ObservedSecurity:
    """Observe a response after the original cipher decrypts it exactly once."""

    def __init__(self, client):
        self.client = client
        self.last_plaintext = b""

    def __getattr__(self, name):
        return getattr(self.client, name)

    def decrypt_data(self, data):
        result = self.client.decrypt_data(data)
        self.last_plaintext = bytes(result)
        return result


def load_official(idf_root, client_root):
    """Import original modules without importing unused hardware transports."""
    os.environ["IDF_PATH"] = str(idf_root)
    sys.path.insert(0, str(client_root))
    # esp_prov imports all transport backends at module import time. Its
    # factories are unused: JSONPeer supplies send_data directly. This empty
    # transport namespace avoids installing or opening any BLE/serial backend.
    sys.modules["transport"] = types.ModuleType("transport")
    spec = importlib.util.spec_from_file_location("official_esp_prov", client_root / "esp_prov.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.config_throw_except = True
    return module, sys.modules["prov"], sys.modules["proto"]


def status_payload(proto, security):
    payload = proto.network_config_pb2.NetworkConfigPayload()
    payload.ParseFromString(security.last_plaintext)
    check(payload.msg == proto.network_config_pb2.TypeRespGetWifiStatus,
          "wrong Wi-Fi status response type")
    check(payload.HasField("resp_get_wifi_status"), "missing Wi-Fi status response")
    check(payload.resp_get_wifi_status.status == 0, "Wi-Fi status command failed")
    return payload.resp_get_wifi_status


async def get_status(esp, proto, peer, security):
    result = await esp.get_wifi_config(peer, security)
    check(result in ("connected", "connecting", "disconnected", "failed"),
          "official client could not interpret Wi-Fi status")
    return result, status_payload(proto, security)


async def wait_status(esp, proto, peer, security, expected):
    deadline = time.monotonic() + 5
    observed = []
    while True:
        state, payload = await get_status(esp, proto, peer, security)
        if not observed or state != observed[-1]:
            observed.append(state)
        if state != "connecting":
            check(state == expected, "unexpected final mock Wi-Fi state: " + state)
            return payload, observed
        check(time.monotonic() < deadline, "mock Wi-Fi connection did not finish")
        await asyncio.sleep(0.02)


async def scan_nonblocking(prov, peer, security):
    request = prov.scan_start_request("wifi", security, blocking=False)
    prov.scan_start_response(security, await peer.send_data("prov-scan", request))
    deadline = time.monotonic() + 5
    while True:
        request = prov.scan_status_request("wifi", security)
        info = prov.scan_status_response(security, await peer.send_data("prov-scan", request))
        if info["finished"]:
            break
        check(time.monotonic() < deadline, "mock asynchronous scan did not finish")
        await asyncio.sleep(0.02)
    check(info["count"] == 1, "asynchronous scan returned wrong mock network count")
    request = prov.scan_result_request("wifi", security, 0, 1)
    result = prov.scan_result_response(security, await peer.send_data("prov-scan", request))
    check(len(result) == 1 and result[0]["ssid"] == "GoNetProv-Demo", "wrong asynchronous scan result")
    # A zero-count page at the end is a valid empty pagination result.
    request = prov.scan_result_request("wifi", security, 1, 0)
    tail = prov.scan_result_response(security, await peer.send_data("prov-scan", request))
    check(tail == [], "scan pagination returned entries past the end")


async def run_scheme(binary, version, esp, prov, proto):
    with JSONPeer(binary, version) as peer:
        metadata = json.loads(await esp.get_version(peer))
        check(metadata["prov"]["sec_ver"] == version, "proto-ver advertised the wrong security version")
        check(await esp.version_match(peer, "v1.1"), "official protocol version check failed")
        check(await esp.has_capability(peer, "wifi_scan"), "wifi_scan capability missing")
        check(await esp.has_capability(peer, "wifi_prov"), "wifi_prov capability missing")
        check(await esp.has_capability(peer, "no_sec") == (version == 0), "no_sec capability inconsistent")
        patch = await esp.get_sec_patch_ver(peer)
        check(patch == (1 if version == 2 else 0), "wrong security patch version")

        # Manager access control is tested with a legitimate official status
        # protobuf before a session exists, rather than malformed random bytes.
        plaintext = esp.get_security(0, 0, "", "")
        try:
            await peer.send_data("prov-config", prov.config_get_status_request("wifi", plaintext))
        except WireError as error:
            check("established" in str(error), "unexpected pre-session rejection")
        else:
            raise TestFailure("Manager accepted configuration traffic without a session")

        security = ObservedSecurity(esp.get_security(
            version, patch, "test-user", "test-password", pop="test-pop", verbose=False))
        check(await esp.establish_session(peer, security), "official session handshake failed")
        state, _ = await get_status(esp, proto, peer, security)
        check(state == "disconnected", "fresh mock backend was not disconnected")

        points = await esp.scan_wifi_APs("ble", peer, security)
        check(points == [{"ssid": "GoNetProv-Demo", "bssid": "020000000001", "channel": 6,
                          "rssi": -42, "auth": "WPA2_PSK"}], "official blocking scan decoded unexpected data")
        await scan_nonblocking(prov, peer, security)

        # The original Apply builder intentionally omits its empty nested
        # protobuf. A valid but unconfigured Apply must return InvalidArgument,
        # not fail transport parsing or destroy the authenticated session.
        request = prov.config_apply_config_request("wifi", security)
        code = prov.config_apply_config_response(security, await peer.send_data("prov-config", request))
        check(code == proto.constants_pb2.InvalidArgument, "Apply without Set was not rejected correctly")

        cases = []
        for name, ssid, password, expected, reason in (
            ("connect", "GoNetProv-Demo", "test-password", "connected", None),
            ("wrong-wifi-password", "GoNetProv-Demo", "wrong-password", "failed", proto.network_constants_pb2.AuthError),
            ("network-not-found", "GoNetProv-absent", "test-password", "failed", proto.network_constants_pb2.WifiNetworkNotFound),
            ("recovery", "GoNetProv-Demo", "test-password", "connected", None),
        ):
            check(await esp.send_wifi_config(peer, security, ssid, password), "official SetWifiConfig failed")
            check(await esp.apply_wifi_config(peer, security), "official ApplyWifiConfig failed")
            payload, states = await wait_status(esp, proto, peer, security, expected)
            if reason is None:
                check(payload.HasField("wifi_connected"), "connected result omitted connection details")
                info = payload.wifi_connected
                check(info.ssid == b"GoNetProv-Demo" and info.ip4_addr == "192.0.2.10" and
                      info.bssid == bytes.fromhex("020000000001") and info.channel == 6,
                      "connected status contains wrong mock details")
            else:
                check(payload.HasField("wifi_fail_reason") and payload.wifi_fail_reason == reason,
                      "Wi-Fi failure reason was missing or incorrect")
            cases.append({"case": name, "states": states, "failure_reason": reason})

        # Exercise the original msg-only control request builders as well.
        request = prov.ctrl_reset_request("wifi", security)
        prov.ctrl_reset_response(security, await peer.send_data("prov-ctrl", request))
        state, _ = await get_status(esp, proto, peer, security)
        check(state == "disconnected", "CtrlReset did not reset the mock backend")
        request = prov.ctrl_reprov_request("wifi", security)
        prov.ctrl_reprov_response(security, await peer.send_data("prov-ctrl", request))
        state, _ = await get_status(esp, proto, peer, security)
        check(state == "disconnected", "CtrlReprov returned inconsistent mock state")
        return {"security": version, "passed": True, "sec_patch_ver": patch,
                "checks": ["proto-ver", "no-session", "handshake", "scan-blocking", "scan-nonblocking",
                           "scan-pagination", "apply-without-set", "set-apply-status", "ctrl-reset", "ctrl-reprov"],
                "connections": cases, "endpoint_calls": peer.counts}


async def reject_credentials(binary, version, esp, prov):
    with JSONPeer(binary, version, session="bad-credentials") as peer:
        client = esp.get_security(version, 1 if version == 2 else 0, "test-user", "wrong-password",
                                  pop="wrong-pop", verbose=False)
        rejected = False
        try:
            await esp.establish_session(peer, client)
        except RuntimeError as error:
            check("authentication failed" in str(error), "unexpected security credential rejection")
            rejected = True
        check(rejected, "Manager did not reject wrong security credentials during proof verification")
        plaintext = esp.get_security(0, 0, "", "")
        try:
            await peer.send_data("prov-config", prov.config_get_status_request("wifi", plaintext))
        except WireError as error:
            check("established" in str(error), "unexpected rejection after bad credentials")
        else:
            raise TestFailure("failed authentication left a usable Manager session")
        return {"security": version, "passed": True, "checks": ["wrong-security-credentials", "failed-session-removed"],
                "endpoint_calls": peer.counts}


def source_metadata(idf_root, client_root):
    files = [idf_root / "components/protocomm/python" / (name + "_pb2.py")
             for name in ("constants", "sec0", "sec1", "sec2", "session")]
    files += [client_root.parents[1] / "python" / (name + "_pb2.py")
              for name in ("network_constants", "network_config", "network_scan", "network_ctrl")]
    files += [client_root / name for name in ("esp_prov.py", "security/security0.py", "security/security1.py",
              "security/security2.py", "security/srp6a.py", "prov/network_prov.py", "prov/network_scan.py", "prov/network_ctrl.py")]
    return {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in files}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--idf-path", default=os.environ.get("IDF_PATH"))
    parser.add_argument("--esp-prov-root", default=os.environ.get("ESP_PROV_ROOT"))
    parser.add_argument("--security", type=int, choices=(0, 1, 2), action="append",
                        help="select schemes; default tests all three")
    parser.add_argument("--testserver", type=Path, help="use a prebuilt internal/testserver binary")
    parser.add_argument("--race", action="store_true", help="build the mock server with Go's race detector")
    parser.add_argument("--report", type=Path, help="also write the JSON report to this file")
    args = parser.parse_args()
    if not args.idf_path or not args.esp_prov_root:
        parser.error("set IDF_PATH and ESP_PROV_ROOT, or pass the corresponding flags")
    idf_root, client_root = Path(args.idf_path).resolve(), Path(args.esp_prov_root).resolve()
    check((client_root / "esp_prov.py").is_file(), "ESP_PROV_ROOT must contain esp_prov.py")
    check((idf_root / "components/protocomm/python/session_pb2.py").is_file(), "IDF_PATH lacks generated protocomm Python schemas")
    esp, prov, proto = load_official(idf_root, client_root)
    report = {"transport": "stdin-json-mock", "python": sys.version.split()[0],
              "dependencies": {name: importlib.metadata.version(name) for name in ("cryptography", "protobuf")},
              "sources": source_metadata(idf_root, client_root), "tests": []}
    project_root = Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory(prefix="go-netprov-upstream-") as temporary:
        binary = args.testserver.resolve() if args.testserver else Path(temporary) / "testserver"
        if not args.testserver:
            command = ["go", "build"] + (["-race"] if args.race else [])
            subprocess.run(command + ["-o", str(binary), "./internal/testserver"], cwd=project_root, check=True)
        for version in sorted(set(args.security or (0, 1, 2))):
            for name, operation in [("provisioning", run_scheme)] + ([] if version == 0 else [("authentication-rejection", reject_credentials)]):
                try:
                    # Official helpers print status strings. Keep stdout as one
                    # machine-readable report and never enable verbose crypto logs.
                    with redirect_stdout(io.StringIO()):
                        if operation is run_scheme:
                            result = asyncio.run(operation(binary, version, esp, prov, proto))
                        else:
                            result = asyncio.run(operation(binary, version, esp, prov))
                    result["suite"] = name
                except Exception as error:
                    result = {"security": version, "suite": name, "passed": False,
                              "error": type(error).__name__ + ": " + str(error),
                              "frames": [f"{frame.filename}:{frame.lineno}:{frame.name}"
                                         for frame in traceback.extract_tb(error.__traceback__)]}
                report["tests"].append(result)
                print(("PASS" if result["passed"] else "FAIL") + f" security={version} {name}", file=sys.stderr)
        report["passed"] = all(test["passed"] for test in report["tests"])
    serialized = json.dumps(report, indent=2) + "\n"
    if args.report:
        args.report.write_text(serialized)
    sys.stdout.write(serialized)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (TestFailure, ImportError, subprocess.CalledProcessError) as error:
        print(type(error).__name__ + ": " + str(error), file=sys.stderr)
        sys.exit(2)
