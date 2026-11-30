#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
PANEL_DIR="$ROOT_DIR/panel-src"
OUT_DIR="${1:-$ROOT_DIR/dist}"

mkdir -p "$OUT_DIR"
OUT_DIR="$(CDPATH= cd -- "$OUT_DIR" && pwd)"

RELEASE_TAG="${RELEASE_TAG:-$(git -C "$ROOT_DIR" describe --tags --always 2>/dev/null || echo dev)}"

echo "==> Building panel frontend assets"
if [ -d "$PANEL_DIR/frontend" ]; then
  (
    cd "$PANEL_DIR/frontend"
    if [ ! -d node_modules ]; then
      npm ci --no-audit --no-fund
    fi
    npm run build
  )
fi

mkdir -p "$PANEL_DIR/internal/web/dist"
touch "$PANEL_DIR/internal/web/dist/.gitkeep"

echo "==> Building hardened Linux amd64 x-ui binary (Version=${RELEASE_TAG})"
(
  cd "$PANEL_DIR"
  CGO_ENABLED=1 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags "-s -w -X github.com/mhsanaei/3x-ui/v3/internal/config.Version=${RELEASE_TAG}" -o "$OUT_DIR/x-ui-linux-amd64" main.go
)

chmod 0755 "$OUT_DIR/x-ui-linux-amd64"
sha256sum "$OUT_DIR/x-ui-linux-amd64"
go version
