#!/usr/bin/env bash
set -euo pipefail
project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
cd "$project_dir"
export GOWORK=off
command -v protoc >/dev/null || { printf 'Install protoc first (validated with 3.21.12).\n' >&2; exit 1; }
mkdir -p .tools internal/pb
GOBIN="$project_dir/.tools" go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.10
proto_files=(constants sec0 sec1 sec2 session network_constants network_config network_scan network_ctrl)
args=(--proto_path=protocol/proto --plugin="protoc-gen-go=$project_dir/.tools/protoc-gen-go"
      --go_out=internal/pb --go_opt=paths=source_relative)
for name in "${proto_files[@]}"; do
    args+=("--go_opt=M$name.proto=github.com/0xbytejay/go-netprov/internal/pb")
done
for name in "${proto_files[@]}"; do
    args+=("protocol/proto/$name.proto")
done
protoc "${args[@]}"
