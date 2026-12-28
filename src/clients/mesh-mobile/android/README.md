# ncmesh Android App (`src/clients/mesh-mobile/android/`)

Native Kotlin / Jetpack Compose Material 3 Android VPN client powered by `ncmesh-vpn-core` (`libncmesh_vpn_core.a`) over a zero-JNI-dataplane C11 JNI bridge (`app/src/main/cpp/ncmesh_jni.c`) and Android `VpnService`.

## Architecture

- **Zero-JNI Hot L3 Dataplane (`app/src/main/cpp/ncmesh_jni.c`)**:
  - Links `libncmesh_vpn_core.a` directly against `src/clients/shared/vpn-core/include/ncmesh_vpn.h`.
  - Attaches the `VpnService` TUN descriptor via `dup(tun_fd)` and runs a dedicated `poll()`/`read()`/`write()` native loop with an atomic fd guard and wake pipe so zero packets cross the JVM/JNI boundary.
- **Android `VpnService` (`NcmeshVpnService` + `AndroidRoutePlan`)**:
  - Narrow overlay routes (`fd00::/16` or shifted ULA + `100.64.0.0/10` or shifted IPv4) in Mesh-only mode.
  - Full default routes (`::/0` + `0.0.0.0/0` when IPv4 is active) in Exit Node mode, with `addDisallowedApplication(packageName)` underlay loop exclusion.
  - Local `*.mesh` Split DNS (`fd00::53` / `100.64.0.53`) ordered ahead of active underlay DNS servers so non-`.mesh` `REFUSED` replies fall through immediately on Android `netd`.
  - `ConnectivityManager.getLinkProperties()` host-route handoff and `NetworkCallback` wake/re-probe on Wi-Fi/cellular handover.
  - Android Cloud Backup disabled (`android:allowBackup="false"`, `data_extraction_rules.xml`) so cryptographic seeds and anti-replay floors are never backed up unencrypted.
- **Jetpack Compose Material 3 UI & Branding**:
  - Dedicated **Android `VpnService`** tunnel client with official adaptive launcher icon, Material You monochrome icon, custom status-bar VPN icon, edge-to-edge system bars, and 5-tab Material 3 navigation (**Peers**, **Pair** with QR code for public NodeId URIs & one-tap Paste/Copy/Share, **Relays**, **Identities** with multi-identity derivation + `.ncmesh-id` encrypted export/import, and **Tunnel** with segmented **Tunnel & Security** / **Live Events** views).

## Building Locally

Prerequisites: Android SDK (API 35), Android NDK, JDK 17+, Rust toolchain + `bindgen-cli`, and Gradle 8.11+.

```bash
# 1. Cross-compile libncmesh_vpn_core.a for Android ABI(s)
export ANDROID_NDK_HOME=/path/to/android-ndk
./src/clients/mesh-mobile/android/scripts/build-rust-android.sh release arm64-v8a

# 2. Run JVM unit tests and build the debug APK
cd src/clients/mesh-mobile/android
gradle testDebugUnitTest assembleDebug -Pncmesh.abis=arm64-v8a -Pncmesh.rustProfile=release
```
