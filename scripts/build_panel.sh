#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
PANEL_DIR="$ROOT_DIR/panel-src"
OUT_DIR="${1:-$ROOT_DIR/dist}"

mkdir -p "$OUT_DIR"
OUT_DIR="$(CDPATH= cd -- "$OUT_DIR" && pwd)"

RELEASE_TAG="${RELEASE_TAG:-$(git -C "$ROOT_DIR" describe --tags --always 2>/dev/null || echo dev)}"
BUILD_COMMIT="${BUILD_COMMIT:-$(git -C "$ROOT_DIR" rev-parse --short=12 HEAD 2>/dev/null || echo "")}"
BUILD_DATE="${BUILD_DATE:-$(git -C "$ROOT_DIR" show -s --format=%cI HEAD 2>/dev/null || date -u +%Y-%m-%dT%H:%M:%SZ)}"

echo "==> Building panel frontend assets"
if [[ -d "$PANEL_DIR/frontend" ]]; then
  (
    cd "$PANEL_DIR/frontend"
    if [[ ! -d node_modules ]]; then
      npm ci --no-audit --no-fund
    fi
    npm run build
  )
fi

mkdir -p "$PANEL_DIR/internal/web/dist"
touch "$PANEL_DIR/internal/web/dist/.gitkeep"

LDFLAGS="-s -w -X github.com/mhsanaei/3x-ui/v3/internal/config.Version=${RELEASE_TAG}"
if [[ -n "$BUILD_COMMIT" ]]; then
  LDFLAGS="${LDFLAGS} -X github.com/mhsanaei/3x-ui/v3/internal/config.buildCommit=${BUILD_COMMIT}"
fi
if [[ -n "$BUILD_DATE" ]]; then
  LDFLAGS="${LDFLAGS} -X github.com/mhsanaei/3x-ui/v3/internal/config.buildDate=${BUILD_DATE}"
fi

for target_arch in amd64 arm64; do
  out_bin="$OUT_DIR/x-ui-linux-${target_arch}"
  echo "==> Building pure-Go static Linux ${target_arch} x-ui binary (Version=${RELEASE_TAG})"
  (
    cd "$PANEL_DIR"
    CGO_ENABLED=0 GOOS=linux GOARCH="$target_arch" \
      go build -trimpath -ldflags "$LDFLAGS" -o "$out_bin" .
  )
  chmod 0755 "$out_bin"
  (cd "$OUT_DIR" && sha256sum "x-ui-linux-${target_arch}" > "x-ui-linux-${target_arch}.sha256")
  if command -v file >/dev/null 2>&1; then
    file "$out_bin"
  fi
done
go version
