# ncmesh Desktop VPN for macOS (Work in Progress)

> **Status: Work in Progress** — Core L3 dataplane, `*.mesh` split DNS, automatic
> conflict-free address-space selection, and the signed `NEPacketTunnelProvider`
> System Extension are implemented and live-tested on macOS 15+. Notarized
> Developer ID `.dmg` packaging and two-node L3 TUN-to-TUN integration tests are
> still in progress.

Native SwiftUI desktop client and `NEPacketTunnelProvider` System Extension
(`MeshTunnelExtension`) built on top of [`ncmesh-vpn-core`](../../shared/vpn-core/README.md)
and `ncmesh` (`src/shared/mesh/` is untouched).

## Architecture

| Component | Path | Role |
| --- | --- | --- |
| `NcmeshApp` | `Sources/NcmeshApp/` | SwiftUI desktop UI, menu bar popover, live telemetry, onboarding |
| `NcmeshCore` | `Sources/NcmeshCore/` | Swift 6 bridge (`VpnFFIBridge`), `LiveEngineActor`, `TunnelController`, `TunnelRouteBuilder`, `UtunInterfaceDetector`, `ExtensionIPCClient`, `VpnStore`, centralized `Settings.swift` |
| `CNcmeshVpn` | `Sources/CNcmeshVpn/` | C module map and `ncmesh_vpn.h` (kept byte-identical with `src/clients/shared/vpn-core/include/ncmesh_vpn.h`) |
| `MeshTunnelExtension` | `Extension/` | Sandboxed macOS System Extension (`NEProvider.startSystemExtensionMode()`) managing the kernel `utun` packet tunnel |
| `ncmesh-vpn-core` | `../../shared/vpn-core/` | Rust static library (`libncmesh_vpn_core.a`) implementing L3 routing, anti-spoofing, split DNS, address-space probing, relay probing, and `ncmesh::MeshService` |

## Runtime Modes

- **System Extension** — Connects to `MeshTunnelExtension` (`ncmesh Mesh VPN`), routing `utunN` L3 packets and `*.mesh` split DNS through the macOS kernel. On launch, the app automatically attaches to System Extension mode if `ncmesh Mesh VPN` is already connecting or connected.
- **Local Mesh** — Runs `ncmesh-vpn-core` in-process (off `@MainActor` via `LiveEngineActor`) with real `ncmesh` UDP/TCP sessions, relay probing, and peer pairing without requiring a signed System Extension.
- **Preview Scenarios** — Deterministic offline scenarios for UI development and testing.

## Automatic Address-Space Selection & Coexistence

`ncmesh` derives each node's canonical overlay IPv6 address inside `fd00::/16`
(leaving `fd7a:115c:a1e0::/48` and other ULA VPNs untouched). Before configuring
`utun`, the engine probes host interfaces (`getifaddrs`) and macOS kernel routes
(`sysctl(NET_RT_DUMP)`) and automatically shifts away from occupied ranges:

- **IPv6 candidates**: `fd00::/16` (canonical) → `fd6e::/16` → `fd6f::/16` → `fd70::/16` → `fd71::/16`
- **IPv4 candidates**: `100.64.0.0/10` (CGNAT) → `198.18.0.0/15` → `172.31.0.0/16` → `172.30.0.0/16` → IPv6-only fallback

Because App Sandbox blocks `sysctl(NET_RT_DUMP)` with `EPERM` inside
`MeshTunnelExtension`, `TunnelController` probes the full host routing table from
the unsandboxed host app (`ncmesh_vpn_probe_host_occupied_cidrs`), passes the
occupied CIDRs in `startVPNTunnel(options:)`, and persists them in
`NETunnelProviderProtocol.providerConfiguration` so reconnects from System
Settings or `scutil --nc start` retain full route awareness.

When shifted, `vpn-core` translates between the local shifted prefix and canonical
wire prefixes at the tunnel edge (RFC 1624 incremental L4 checksum updates) so
peers remain interoperable regardless of local host conflicts. The active `utunN`
interface, route-probe source, and every skipped conflict are reported in **Tunnel
& Security**, **Live Events**, and diagnostics.

## Build & Run

Requires macOS 14+ (tested on macOS 15 ARM64), Rust 1.99+, Xcode 16+ / Swift 6,
and `xcodegen` (for signed System Extension builds).

### Unsigned local app (`Local Mesh` & `Preview Scenarios`)

```sh
cd src/clients/mesh-desktop/macos
./Scripts/bundle-app.sh release
open build/ncmesh.app
```

### Signed app with `MeshTunnelExtension` (real kernel `utun`)

macOS requires the host app to be signed with Network Extension + System
Extension entitlements and launched from `/Applications/ncmesh.app`.

```sh
# 1. Build the optimized Rust static library
MACOSX_DEPLOYMENT_TARGET=14.0 cargo build --release --locked -p ncmesh-vpn-core

# 2. Generate the Xcode project and build a signed Release bundle
cd src/clients/mesh-desktop/macos
./Scripts/build-signed-app.sh Release

# 3. Install into /Applications and launch
pkill -x NcmeshApp 2>/dev/null || true
rm -rf /Applications/ncmesh.app
ditto build/ncmesh-signed.app /Applications/ncmesh.app
open /Applications/ncmesh.app
```

- `build-signed-app.sh` auto-detects `DEVELOPMENT_TEAM` from your installed
  Apple signing certificate and stamps `CURRENT_PROJECT_VERSION` (`YYYYMMDDHHMM`)
  so `sysextd` recognizes upgrades cleanly.
- On first activation, approve `MeshTunnelExtension` in **System Settings →
  General → Login Items & Extensions → Network Extensions** and allow the
  **ncmesh Mesh VPN** configuration.
- Local development builds use Mac Team Development provisioning
  (`packet-tunnel-provider`). Standalone Developer ID distribution requires a
  Developer ID Provisioning Profile with `packet-tunnel-provider-systemextension`
  and notarization.

## Verifying a Live Kernel Tunnel

Once **System Extension** is connected:

```sh
# Tunnel status, assigned IPv6/IPv4 addresses, routes, and split DNS
scutil --nc status "ncmesh Mesh VPN"

# Kernel routes (example on a host with Tailscale on 100.64/10 and en0 on 198.18/15)
netstat -rn -f inet6 | grep '^fd00'
netstat -rn -f inet | grep -E '^(172\.31|198\.18|100\.64)'

# *.mesh split DNS (non-.mesh queries return REFUSED)
dig +short @fd00::53 macbook-pro.mesh AAAA
dig +short @fd00::53 example.com A

# Ping a paired peer by *.mesh hostname
ping6 <peer-name>.mesh
```

Note: Pairing with `ncmesh-browser-peer.html` over WebRTC delivers raw IPv6
datagrams end-to-end and supports app-layer **Ping** from the UI, while kernel
`ping6` Echo Replies require an L3/TUN peer with an ICMPv6 stack.

## Hardware Security Key Custody (FIDO2 `hmac-secret` & YubiKey OTP)

Open **Tunnel & Security → Hardware Security Key Custody** in `ncmesh.app` to seal your 32-byte
post-quantum `.crypto_seed` into a multi-slot `.crypto_seed.hwkey` envelope (byte-for-byte
compatible with `ncmesh-vpnd` / `ncmesh-vpnctl` on Linux):

- **Zero external installs (FIDO2 CTAP2 `hmac-secret`)**: Built directly on Apple `IOKit.hid`,
  `CryptoKit`, and `CommonCrypto` — works out of the box with YubiKey 5 / Security Key,
  Nitrokey 3, SoloKey / Solo 2, Google Titan, Feitian, Token2, and other CTAP2 keys (both
  PIN-less and PIN-protected).
- **Optional OTP Challenge-Response**: Supports YubiKey OTP Slot 1/2 when `ykchalresp`
  (`brew install ykpers`) is installed.
- **Work-only-while-attached**: Removes `.crypto_seed` from disk and macOS Keychain; unlocks
  only into a transient per-session directory (`Local Mesh`) or memory-only XPC
  `startTunnel(options:)` (`System Extension`), stops the tunnel and wipes the session seed
  immediately via `IOHIDManagerRegisterDeviceRemovalCallback` when unplugged, and enforces a
  host-app keepalive lease inside `MeshTunnelExtension` so quitting `ncmesh.app` cannot bypass
  unplug protection.

## Tests & Static Checks

```sh
# Rust core tests, clippy, and C99 header parity (from repo root)
cargo test --locked -p ncmesh-vpn-core
cargo clippy --locked -p ncmesh-vpn-core --all-targets -- -D warnings
clang -std=c99 -Wall -Wextra -Werror -pedantic -fsyntax-only src/clients/shared/vpn-core/include/ncmesh_vpn.h
cmp -s src/clients/shared/vpn-core/include/ncmesh_vpn.h src/clients/mesh-desktop/macos/Sources/CNcmeshVpn/ncmesh_vpn.h

# Swift unit/integration tests and strict Swift 6 extension typecheck
cd src/clients/mesh-desktop/macos
swift test --disable-sandbox
swiftc -typecheck -swift-version 6 -warnings-as-errors \
  -I .build/debug/Modules -I Sources/CNcmeshVpn \
  Extension/main.swift Extension/PacketTunnelProvider.swift
```
