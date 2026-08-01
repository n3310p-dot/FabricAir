#!/usr/bin/env sh
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
OUT="${ROOT}/dist"
mkdir -p "$OUT"

cd "$ROOT"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
  -trimpath \
  -ldflags "-s -w" \
  -o "$OUT/fabricair-node-agent-linux-amd64" \
  ./cmd/fabricair-node-agent

echo "$OUT/fabricair-node-agent-linux-amd64"
