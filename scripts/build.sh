#!/usr/bin/env bash
set -eu

# Run from the repository root so build output paths are stable.
cd "$(dirname "$0")/.."

TARGET_ARCH="${GOARCH:-amd64}"

# Run tests and vet on the host architecture.
(
  unset GOOS GOARCH
  go test ./...
  go vet ./...
)

for os in windows linux; do
  ext=""
  if [ "$os" = windows ]; then ext=".exe"; fi
  out="dist/$os-$TARGET_ARCH"
  mkdir -p "$out"
  for role in server client; do
    CGO_ENABLED=0 GOOS="$os" GOARCH="$TARGET_ARCH" go build -trimpath \
      -o "$out/tunnel-$role$ext" "./cmd/$role"
  done
done

echo "built artifacts:"
find dist -maxdepth 2 -type f | sort
