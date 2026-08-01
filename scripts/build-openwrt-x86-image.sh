#!/usr/bin/env sh
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
VERSION="${OPENWRT_VERSION:-25.12.5}"
TARGET="${OPENWRT_TARGET:-x86/64}"
PROFILE="${OPENWRT_PROFILE:-generic}"
BASE_URL="${OPENWRT_BASE_URL:-https://downloads.openwrt.org/releases/${VERSION}/targets/${TARGET}}"
WORK="${OPENWRT_BUILD_ROOT:-${ROOT}/dist/openwrt-imagebuilder-${VERSION}}"
IMAGEBUILDER_FILE="openwrt-imagebuilder-${VERSION}-x86-64.Linux-x86_64.tar.zst"

# Keep Day-0 image lean. Add Asterisk packages once the no-op check-in image
# boots reliably on the lab hardware.
PACKAGES="${OPENWRT_PACKAGES:-ca-bundle luci wireguard-tools kmod-wireguard}"

"${ROOT}/scripts/prepare-openwrt-overlay.sh" >/dev/null

mkdir -p "$WORK"
cd "$WORK"

if [ ! -f "$IMAGEBUILDER_FILE" ]; then
  curl -fL -O "${BASE_URL}/${IMAGEBUILDER_FILE}"
fi
if [ ! -f sha256sums ]; then
  curl -fL -O "${BASE_URL}/sha256sums"
fi

grep "[ *]${IMAGEBUILDER_FILE}$" sha256sums | sha256sum -c -

BUILDER_DIR="openwrt-imagebuilder-${VERSION}-x86-64.Linux-x86_64"
if [ ! -d "$BUILDER_DIR" ]; then
  tar --zstd -xf "$IMAGEBUILDER_FILE"
fi

cd "$BUILDER_DIR"
make image PROFILE="$PROFILE" PACKAGES="$PACKAGES" FILES="${ROOT}/dist/openwrt-overlay"

echo "Built images:"
find bin/targets -type f \( -name '*.img.gz' -o -name '*.vmdk' -o -name '*.qcow2' -o -name '*.manifest' \) -print | sort
