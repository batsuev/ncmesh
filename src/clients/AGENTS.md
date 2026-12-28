# `src/clients` Guidelines (VPN Core & Desktop Clients)

## Enforced Invariants (`shared/vpn-core/`, `mesh-desktop/macos/`)

- **FFI & Boundaries**: Keep `shared/vpn-core/include/ncmesh_vpn.h` identical to
  `mesh-desktop/macos/Sources/CNcmeshVpn/ncmesh_vpn.h`. Wrap `extern "C"` in `catch_unwind`;
  wipe secret buffers with `mesh_crypto_wipe`; keep `?query`/`priv_` URI redaction parity.
  Never edit `src/shared/mesh/` from client tasks.
- **Settings**: Keep all caps, timeouts, and CIDRs in `settings.rs` and `Settings.swift` via
  context-scoped accessors (zero inline constants). `Package.swift` prefers
  `target/release/libncmesh_vpn_core.a` over `target/debug`—rebuild release to avoid shadowing.
- **SYSX / NEPacketTunnelProvider**: Keep `Extension/main.swift` calling
  `NEProvider.startSystemExtensionMode()`. Never add `NEMachServiceName` violating App Sandbox
  App Group prefixes (IPC uses `sendProviderMessage`/`handleAppMessage`). Never call blocking
  `Host.current()` in `startTunnel`. Keep `packetFlow` / `VpnFFIBridge` RWLock dataplane
  unblocked by control FFI. Serialize `setTunnelNetworkSettings` before IPC acks; enforce
  bounded IPC timeouts and coalesced heartbeat polling.
- **Address Space & Security**: Use narrow `fd00::/16` + fallback ULA/IPv4 shifting with RFC
  1624 edge translation, self-interface exclusion, and `sa_len`-clamped BSD sockaddr decoding.
  Enforce canonical wire anti-spoof (block overlay/DNS spoofing from Exit Nodes), dynamic
  `excludedRoutes` loop guard (omit overlapping RFC 1918 on shifted IPv4; `/32` mask when
  IPv4 is unavailable/disabled under Exit Node), `.seq`/`.floor` preservation on peer removal,
  and crash-atomic `0600` metadata with zero secrets.
- **UI & Telemetry**: Zero synthetic timers/bars; never claim `"Protected"`, `"Keychain"`,
  `"IP_BOUND_IF"`, `"utun4"`, or `"9.3M"` unless implemented. Keep all fonts `>= 12pt`. Pause
  `TimelineView` and pulse rings when idle, occluded, backgrounded, or under Reduce Motion;
  cache `CIContext`/QR images and URI previews outside `body`.

## Known Gaps (Do Not Assume)

- macOS is client-side Exit Node only (no macOS NAT exit-server mode). Server-side Exit Node
  (`--exit-server`) and RAM-only ephemeral identity (`--ephemeral`) are implemented in
  `ncmesh-vpn-core` (`VpnConfig::exit_server`, strict canonical `src_ip` + destination
  anti-spoof + per-peer `can_exit` forwarding) and `ncmesh-vpn-linux` (`ncmesh-vpnd` for
  Linux `nftables` `table inet ncmesh_exit` + `/run/ncmesh-ephemeral` `tmpfs`/`ramfs` and
  FreeBSD `pf` anchor `ncmesh_exit` + `/var/run/ncmesh-ephemeral` `tmpfs`/`mfs`, with
  secure `.crypto_seed` wipe + rule/sysctl teardown on shutdown).
- `bundle-app.sh` builds unsigned `.liveLocal`-only `ncmesh.app`; signed SYSX requires
  `build-signed-app.sh` (auto-stamps `CURRENT_PROJECT_VERSION`; Apple Development uses
  `packet-tunnel-provider`; Developer ID distribution requires
  `packet-tunnel-provider-systemextension` + notarization).
- Sandboxed SYSX gets `EPERM` on `sysctl(NET_RT_DUMP)`, so host-route handoff via
  `ncmesh_vpn_probe_host_occupied_cidrs()` + `providerConfiguration` persistence is required
  for full kernel route awareness; `utunN` is dynamic and detected via `UtunInterfaceDetector`
  + `get_tunnel_info` IPC; stateless `UriPreview::parse` previews canonical prefixes.

## Local Verification

- Rust (`vpn-core`, Linux/FreeBSD/Windows headless daemon & desktop UI): `cargo test --locked -p ncmesh-vpn-core -p ncmesh-vpn-linux -p ncmesh-vpn-windows -p ncmesh-desktop`, `cargo clippy --locked -p ncmesh-vpn-core -p ncmesh-vpn-linux -p ncmesh-vpn-windows -p ncmesh-desktop --all-targets -- -D warnings`, `clang -std=c99 -Wall -Wextra -Werror -pedantic -fsyntax-only src/clients/shared/vpn-core/include/ncmesh_vpn.h`, `cmp -s` both headers.
- Windows (`src/clients/mesh-desktop/windows/`): `cargo rustc --locked -p ncmesh-vpn-core --lib --crate-type cdylib`, `cargo test --locked -p ncmesh-vpn-core -p ncmesh-vpn-windows`, `dotnet test src/clients/mesh-desktop/windows/app/NcmeshCore.Tests/NcmeshCore.Tests.csproj`, and `dotnet build src/clients/mesh-desktop/windows/app/NcmeshApp/NcmeshApp.csproj -p:Platform=x64` (keep `ncmesh-vpn-core` `crate-type` as `["rlib", "staticlib"]` in `Cargo.toml` so macOS SwiftPM never picks up a stray `.dylib`).
- Android (`src/clients/mesh-mobile/android/`): `./src/clients/mesh-mobile/android/scripts/build-rust-android.sh debug arm64-v8a`, then `cd src/clients/mesh-mobile/android && gradle --no-daemon testDebugUnitTest assembleDebug -Pncmesh.abis=arm64-v8a -Pncmesh.rustProfile=debug` (C11 JNI bridge `app/src/main/cpp/ncmesh_jni.c` links `libncmesh_vpn_core.a` directly against `shared/vpn-core/include/ncmesh_vpn.h` with a zero-JNI native TUN reader/writer loop).
- iOS (`src/clients/mesh-mobile/ios/`): `cmp -s src/clients/shared/vpn-core/include/ncmesh_vpn.h src/clients/mesh-mobile/ios/Sources/CNcmeshVpn/ncmesh_vpn.h`, `cargo build --locked -p ncmesh-vpn-core && (cd src/clients/mesh-mobile/ios && swift test --disable-sandbox)`, and `./src/clients/mesh-mobile/ios/Scripts/build-ios-app.sh debug iphonesimulator` (on macOS with Xcode 16 + XcodeGen).
- FreeBSD headless build (no GUI; `rc.d` script in `mesh-desktop/freebsd/`): `cargo build --locked -p ncmesh-vpn-core -p ncmesh-vpn-linux` and `cargo test --locked -p ncmesh-vpn-core -p ncmesh-vpn-linux`.
- Linux kernel netns test: `unshare -Urn cargo test --locked -p ncmesh-vpn-linux --test linux_kernel_tests -- --nocapture`.
- macOS (`cd src/clients/mesh-desktop/macos`): `swift test --disable-sandbox`, `swiftc -typecheck -swift-version 6 -warnings-as-errors -I .build/debug/Modules -I Sources/CNcmeshVpn Extension/main.swift Extension/PacketTunnelProvider.swift`, `./Scripts/bundle-app.sh release`, `plutil -lint build/ncmesh.app/Contents/Info.plist`, then `make check`.
