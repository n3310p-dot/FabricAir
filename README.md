# FabricAir Node Agent

Day-0 local node agent for FabricAir appliances: a small Go binary plus an
OpenWrt overlay that lets a piece of hardware boot, generate its own identity,
display a short adoption code, and check in with a management server until
someone claims it.

The first goal is intentionally small:

```text
boot
load or create factory identity
display four digit adoption code locally
check in outbound over HTTPS
wait for claim
receive signed no-op desired-state bundle
verify and store last-known-good bundle
report active checksum on the next check-in
```

It does not configure Asterisk, WireGuard, DHCP, DNS, firewall, phones, or
customer traffic yet.

Role installs are handled after claim by signed desired-state bundles. For an
`asterisk_pbx` role, do not treat `asterisk` plus `asterisk-pjsip` as enough.
Getting a public-node lab call to survive answer needed RTP, bridge, and codec
packages too:

```text
asterisk-res-rtp-asterisk
asterisk-bridge-simple
asterisk-bridge-native-rtp
asterisk-bridge-builtin-features
asterisk-codec-ulaw
asterisk-codec-alaw
```

Failure signatures if those are missing:

```text
No RTP engine was found
Could not create class basic. No technology to support it.
```

## Build

```bash
./scripts/build-linux-amd64.sh
```

Output:

```text
dist/fabricair-node-agent-linux-amd64
```

## Local Test

```bash
FABRICAIR_STATE_PATH=/tmp/fabricair-node-state.json \
FABRICAIR_BUNDLE_PATH=/tmp/fabricair-last-known-good.json \
./dist/fabricair-node-agent-linux-amd64 -once
```

## Creating Your Own Node

1. Add your own SSH public key to
   `openwrt/files/etc/dropbear/authorized_keys` (it ships empty on purpose —
   with no key present, `fabricair-day0-ssh` leaves Dropbear/uHTTPd off by
   default instead of shipping a key nobody asked for).
2. Build the overlay and image:

   ```bash
   ./scripts/prepare-openwrt-overlay.sh
   ./scripts/build-openwrt-x86-image.sh
   ```

   `build-openwrt-x86-image.sh` downloads the official OpenWrt ImageBuilder
   for the target release, verifies it against OpenWrt's published
   `sha256sums`, and builds an x86-64 image with the overlay baked in.
3. Flash the resulting image (`dist/openwrt-imagebuilder-*/bin/targets/...`)
   to your hardware and boot it.
4. On boot the node generates a factory ID and a four digit adoption code,
   shown on `/etc/issue`, `/etc/banner`, and a small local web page. It then
   checks in to the configured `endpoint` (see Config below) and waits to be
   claimed.

If you're pointing the node at your own management server instead of a
maintainer-hosted one, set `endpoint` and `signing_key` (below) to match.

## OpenWrt Overlay

```bash
./scripts/prepare-openwrt-overlay.sh
```

Output:

```text
dist/openwrt-overlay/
```

Copy that overlay into the OpenWrt x86 image builder or onto a running node.
Enable the service on OpenWrt:

```sh
/etc/init.d/fabricair-node enable
/etc/init.d/fabricair-node start
```

## Config

OpenWrt config lives at `/etc/config/fabricair`:

```text
config fabricair 'node'
	option enabled '1'
	option endpoint 'https://your-server.example/node/check-in'
	option state_path '/etc/fabricair/node-state.json'
	option bundle_path '/etc/fabricair/last-known-good-bundle.json'
	option image_version 'openwrt-day0-storagebundle'
	option hardware_profile 'openwrt-x86'
	option interval '30'
	option signing_key 'must-match-the-server-bundle-signing-key'
```

`signing_key` verifies the HMAC-SHA256 signature on desired-state bundles the
server sends back. The binary ships with a placeholder default
(`changeme-set-your-own-bundle-signing-key`) that will never verify against a
correctly configured server — set a real, random, per-deployment value on
both sides. Don't reuse the placeholder; it exists only so the binary starts
without a config file during local testing.

Persistent state lives at:

```text
/etc/fabricair/node-state.json
/etc/fabricair/last-known-good-bundle.json
```

The local adoption display is refreshed on boot and after check-in:

```text
/tmp/fabricair-adoption.txt
/etc/banner
/etc/issue
/www/index.html
```

New node identities use a four digit adoption code so someone can read the
number off the appliance and enter it in a claim portal without ever seeing
the factory ID.

## Hardware Lab Notes

Development log from bringing up the first x86 lab hardware, kept here
because the failure signatures are useful to anyone repeating the bring-up:

```text
v2: OpenWrt x86 hardware booted, checked in, was claimed, and promoted the
    signed no-op bundle.
v3: hardware booted and checked in with image_version openwrt-day0-ssh, but
    SSH/HTTP/HTTPS were closed.
v4: rebuilt with corrected day-0 firewall ordering and a late boot helper
    that restarts firewall, Dropbear, and uHTTPd after first-boot network
    setup. Hardware opened SSH and HTTP, accepted key-based SSH, was
    claimed, promoted the no-op bundle locally, and reported matching
    active/desired checksums to the server.
inventory hot-swap: updated the node agent to report CPU, memory, mounted
    filesystem capacity, raw block devices, NIC inventory, and service
    placeholders through health_json.
v5: fresh openwrt-day0-inventory image booted, checked in with baked
    inventory reporting, was claimed, promoted the signed no-op bundle, and
    reported matching active/desired checksums.
internal install: built openwrt-day0-automount and wrote it to the
    appliance's internal disk, replacing a prior OS layout. The internal
    root partition was mounted read-only and verified to contain FabricAir
    services.
internal boot: booted from the internal disk, checked in as
    openwrt-day0-automount, was claimed, and promoted its signed no-op
    bundle with matching active/desired checksums.
storage bundle: node agent now applies signed prepare_storage dry-run
    bundles, writes /var/run/fabricair-storage-prepare.json, reports the
    result through health_json, and promotes the dry-run checksum.
    Destructive apply is guarded and requires a supported partition
    creation tool.
```

The next image should preserve inventory reporting and move beyond all-ports
DHCP lab mode by separating the appliance into intentional WAN/LAN/recovery
behavior.

## License

Apache License 2.0. See [LICENSE](LICENSE).
