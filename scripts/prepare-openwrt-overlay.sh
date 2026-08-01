#!/usr/bin/env sh
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
OUT="${ROOT}/dist/openwrt-overlay"
BIN="${ROOT}/dist/fabricair-node-agent-linux-amd64"

if [ ! -x "$BIN" ]; then
  "$ROOT/scripts/build-linux-amd64.sh" >/dev/null
fi

rm -rf "$OUT"
mkdir -p "$OUT/usr/bin" "$OUT/usr/sbin" "$OUT/etc"
cp "$BIN" "$OUT/usr/bin/fabricair-node-agent"
chmod 0755 "$OUT/usr/bin/fabricair-node-agent"
if [ -d "$ROOT/openwrt/files/usr" ]; then
  cp -R "$ROOT/openwrt/files/usr/." "$OUT/usr/"
fi
cp -R "$ROOT/openwrt/files/etc/." "$OUT/etc/"
chmod 0755 "$OUT/etc/init.d/fabricair-node"
if [ -f "$OUT/etc/init.d/fabricair-storage" ]; then
  chmod 0755 "$OUT/etc/init.d/fabricair-storage"
fi
if [ -d "$OUT/usr/sbin" ]; then
  chmod 0755 "$OUT"/usr/sbin/*
fi
if [ -d "$OUT/etc/uci-defaults" ]; then
  chmod 0755 "$OUT"/etc/uci-defaults/*
fi

echo "$OUT"
