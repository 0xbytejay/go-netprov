#!/usr/bin/env python3
"""JSON bridge to the unmodified, independently installed Espressif client.

No protocol or cryptographic implementation lives in this bridge. The generated
protobuf modules and Security1/Security2 classes are loaded from the supplied
ESP-IDF and network_provisioning source trees.
"""
import argparse
import importlib
import json
from pathlib import Path
import sys
import types

parser = argparse.ArgumentParser()
parser.add_argument("--client-root", required=True)
parser.add_argument("--idf-root", required=True)
parser.add_argument("--version", type=int, required=True)
parser.add_argument("--pop", default="")
parser.add_argument("--username", default="")
parser.add_argument("--password", default="")
args = parser.parse_args()

# Load only the original protocomm protobuf modules. The client's normal proto
# __init__.py also imports unrelated Wi-Fi schemas, which are unnecessary here.
sys.path.insert(0, str(Path(args.idf_root) / "components/protocomm/python"))
proto = types.ModuleType("proto")
for name in ("constants", "sec0", "sec1", "sec2", "session"):
    setattr(proto, name + "_pb2", importlib.import_module(name + "_pb2"))
sys.modules["proto"] = proto
sys.path.insert(0, args.client_root)

if args.version == 1:
    from security.security1 import Security1
    client = Security1(args.pop, False)
elif args.version == 2:
    from security.security2 import Security2
    client = Security2(1, args.username, args.password, False)
else:
    raise ValueError("This bridge tests Security 1 and Security 2")

for line in sys.stdin:
    try:
        request = json.loads(line)
        data = bytes.fromhex(request.get("data", ""))
        if request["op"] == "start":
            result = client.security_session(None)
        elif request["op"] == "advance":
            # esp_prov transports hand their session callback Latin-1 strings.
            result = client.security_session(data.decode("latin-1"))
        elif request["op"] == "encrypt":
            result = client.encrypt_data(data)
        elif request["op"] == "decrypt":
            result = client.decrypt_data(data)
        else:
            raise ValueError("Unknown test operation")
        if isinstance(result, str):
            result = result.encode("latin-1")
        print(json.dumps({"data": None if result is None else result.hex()}), flush=True)
    except Exception as error:
        # Never serialize exception messages or credentials into test output.
        print(json.dumps({"error": type(error).__name__}), flush=True)
