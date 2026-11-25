#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
PANEL_DIR="$ROOT_DIR/panel-src"
OUT_DIR="${1:-$ROOT_DIR/dist}"

mkdir -p "$OUT_DIR"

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

echo "==> Building hardened Linux amd64 x-ui binary (H01 AWG zero-downtime enabled)"
(
  cd "$PANEL_DIR"
  CGO_ENABLED=1 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags "-w -s" -o "$OUT_DIR/x-ui-linux-amd64" main.go
)

chmod 0755 "$OUT_DIR/x-ui-linux-amd64"
sha256sum "$OUT_DIR/x-ui-linux-amd64"
go version
