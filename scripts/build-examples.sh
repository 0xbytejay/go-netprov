#!/usr/bin/env bash
set -euo pipefail
project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
cd "$project_dir"
export GOWORK=off
module_dir=$(go list -m -f '{{.Dir}}' github.com/0xbytejay/go-netprov)
if [[ $(cd "$module_dir" && pwd -P) != "$project_dir" ]]; then
    printf 'Refusing to build examples against a different library: %s\n' "$module_dir" >&2
    exit 1
fi
export GOOS=${GOOS:-linux}
export GOARCH=${GOARCH:-arm64}
export CGO_ENABLED=0
mkdir -p output/bin
for example in ble-provisioning mock-backend custom-endpoint network-status; do
    go build -mod=readonly -trimpath -o "output/bin/$example-$GOOS-$GOARCH" "./example/$example"
done
printf 'Built examples from local source %s for %s/%s\n' "$module_dir" "$GOOS" "$GOARCH"
