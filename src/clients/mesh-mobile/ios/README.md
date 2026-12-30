# ncmesh iOS VPN App

Native iOS 17+ SwiftUI application and `NEPacketTunnelProvider` Network Extension backed directly by `ncmesh-vpn-core` (`libncmesh_vpn_core.a` via `CNcmeshVpn` C99 FFI).

## Architecture

- **VPN-only Network Extension (`Extension/PacketTunnelProvider.swift`)**: Drives `ncmesh-vpn-core` over `NEPacketTunnelFlow` with non-blocking `OSAllocatedUnfairLock` dataplane reads, `NWPathMonitor` network-change wake notifications, split-tunnel `fd00::/16` + CGNAT IPv4 + `*.mesh` split DNS, and Exit Node full-tunnel `::/0` + `0.0.0.0/0` with dynamic `/128` & `/32` underlay loop exclusions (`IosTunnelRoutePlan`).
- **iOS Keychain Seed Custody (`Sources/NcmeshIosCore/KeychainSeedStore.swift`)**: Hydrates the 32-byte `.crypto_seed` from iOS Keychain (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`) into a backup-excluded transient directory on tunnel start and securely zero-overwrites and deletes it on tunnel stop so zero plaintext seed sits at rest.
- **SwiftUI App (`App/`)**: 5-tab interface (`Peers`, `Pair`, `Relays`, `Identities`, `Tunnel`) with `ncmesh://` deep links, cached CoreImage QR generation, multi-identity lifecycle, and encrypted armored backup export/import.

## Building & Testing (macOS + Xcode 16)

```bash
# 1. Run Swift core + live Rust FFI unit tests on macOS host:
cargo build --locked -p ncmesh-vpn-core
cd src/clients/mesh-mobile/ios
swift test --disable-sandbox

# 2. Cross-compile Rust staticlib and build the iOS Simulator app + Packet Tunnel Extension:
./Scripts/build-ios-app.sh debug iphonesimulator

# 3. Release device build (configure DEVELOPMENT_TEAM in Xcode for signing):
./Scripts/build-ios-app.sh release iphoneos
```
