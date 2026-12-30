# ncmesh Voice — Native iOS CallKit Example

Standalone native iOS 17+ SwiftUI voice calling app (zero WebView / zero embedded browser) backed by the shared Rust `ncmesh-voice-core` engine (`examples/android-voice/rust/`), Apple **CallKit**, **AVAudioEngine**, and hardware **iOS Keychain** seed custody.

## Features & Cross-Platform Interoperability

- **Browser (`https://mymesh.dev`) & Android parity**:
  - **Pinned short links**: Hosts automatically publish ~112-char `https://mymesh.dev/#call=<43-char-secret>.<43-char-pin>` links over unmodified `mesh-relay` nodes (QUIC UDP cover) with SHA-256 host-key pinning; joiners paste or deep-link them directly.
  - **Room Locking**: Host `Lock` / `Unlock` disables active short links and rejects new joins with `"room is locked"`; unlocking mints a fresh link.
  - **Direct 1-to-1 calling**: `ncmesh-call:` cards and `ncmesh://` addresses ring on stream port `7401` and present native iOS **CallKit** incoming call screens (Lock Screen / CarPlay / Bluetooth headset Answer & Decline).
  - **Dual-codec full-duplex audio**: Captures 16 kHz G.711 µ-law (320 B/20 ms frame) via `AVAudioEngine` with RMS VAD and decodes both incoming **G.711 µ-law 16 kHz** (Android/iOS) and **Opus 48 kHz** (browser WebCodecs via native CoreAudio `AVAudioConverter`) into a multi-speaker `tanh` soft-clipping `JitterMixer`.
  - **Zero plaintext seed at rest**: Hydrates `.crypto_seed` from iOS Keychain (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`) on start and wipes the transient file on stop.

## Building & Testing (macOS + Xcode 16)

```bash
# 1. Run Swift core + live Rust FFI unit tests on macOS host:
cargo build --locked -p ncmesh-voice-core
cd examples/ios-voice
swift test --disable-sandbox

# 2. Cross-compile Rust staticlib and build the iOS Simulator app:
./Scripts/build-ios-voice.sh debug iphonesimulator

# 3. Release device build (configure DEVELOPMENT_TEAM in Xcode for signing;
#    optionally add `applinks:mymesh.dev` Associated Domains for 1-tap Safari universal links):
./Scripts/build-ios-voice.sh release iphoneos
```
