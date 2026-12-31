#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

ARCH="${GOARCH:-amd64}"

need_build=0
for path in \
  "dist/windows-$ARCH/tunnel-server.exe" \
  "dist/windows-$ARCH/tunnel-client.exe" \
  "dist/linux-$ARCH/tunnel-server" \
  "dist/linux-$ARCH/tunnel-client"; do
  if [ ! -f "$path" ]; then
    need_build=1
  fi
done
if [ "$need_build" = "1" ]; then
  echo "build artifacts missing for GOARCH=$ARCH; running scripts/build.sh" >&2
  GOARCH="$ARCH" bash scripts/build.sh
fi

(
  unset GOOS GOARCH
  go run ./scripts/releasepack -arch "$ARCH"
)
