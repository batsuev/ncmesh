# ncmesh Voice — Native Android Phone API Example App

100% native Android voice calling example app (**zero WebView, zero embedded browser**) built directly over `ncmesh` (`ML-KEM-768` + `ML-DSA-65` + AEAD + padded QUIC/TLS cover) and interoperable on the wire with [`examples/browser-voice/`](../browser-voice/).

## Highlights

- **Native Android Phone / Telecom API (`android.telecom`):**
  - Registers a self-managed `PhoneAccount` (`CAPABILITY_SELF_MANAGED`, `ncmesh-call` URI scheme) via `TelecomManager` and `NcmeshConnectionService`.
  - Incoming calls from a browser or another Android device ring natively via `ConnectionService` + `Notification.CallStyle.forIncomingCall` full-screen lockscreen UI (`IncomingCallActivity`) + system ringtone/vibration.
  - Native call audio routing (**Earpiece**, **Speaker**, **Bluetooth**, **Wired Headset**), **Hold/Resume**, **Mute**, and ear proximity screen-off wake lock.
- **Native Rust `ncmesh-voice-core` (`rust/`):**
  - Speaks the exact same `ncmesh` wire protocol as `examples/browser-voice/`:
    - Stream port `7400`: length-prefixed JSON `VoiceRoom` Star/Host fan-out (up to 32 participants).
    - Stream port `7401`: direct 1-to-1 call ring signaling (`ring` / `ringing` / `accept` / `decline` / `cancel`).
    - Media datagrams: compact 12-byte `'V'` header + audio payload.
  - Linked statically via C11 JNI (`app/src/main/cpp/ncmesh_voice_jni.c`) — zero `libprotobuf.so`, zero JS engine.
  - Hardware/TEE Android Keystore AES-256-GCM custody for the node's 32-byte `.crypto_seed` (zero plaintext seed at rest).
- **Native Full-Duplex Audio (`AudioRecord` + `AudioTrack`):**
  - Captures 16 kHz `VOICE_COMMUNICATION` PCM with hardware `AcousticEchoCanceler`, `NoiseSuppressor`, and `AutomaticGainControl`, encoding 20 ms G.711 µ-law frames (`320 B`).
  - Decodes **both** G.711 µ-law 16 kHz (`codec = 1`) and browser WebCodecs Opus 48 kHz (`codec = 0`, via Android's built-in `MediaCodec` `audio/opus` decoder) into a per-peer adaptive `JitterMixer` at 48 kHz.

## Calling Between Browser and Android

1. **Browser → Android (Ring Phone Natively):**
   - On Android, enable **Accept Incoming Calls** and tap **Copy Card** (`ncmesh-call:?v=1...`).
   - Open `examples/browser-voice/` (`make browser && node examples/browser-voice/serve.mjs --port 8080`), paste the card into the input field, and click **Call**.
   - Android rings via the native Telecom Phone API (`IncomingCallActivity`); tap **Answer** for encrypted full-duplex audio.
2. **Android → Browser (Join Room or Direct Call):**
   - In `examples/browser-voice/`, click **Start Call** (or toggle **Accept incoming calls** to get a browser `ncmesh-call:?v=1...` card).
   - On Android, paste the `ncmesh-voice:?v=2...` room invite or `ncmesh-call:?v=1...` card and tap **Join Room** / **Call**.

## Build & Test

```bash
# 1. Rust core unit + two-node relay loopback tests
cargo test --locked -p ncmesh-voice-core

# 2. Cross-compile Rust staticlib for Android ABI(s)
./examples/android-voice/android/scripts/build-rust-android.sh debug x86_64

# 3. Run Android unit tests and build APK
cd examples/android-voice/android
gradle --no-daemon testDebugUnitTest assembleDebug -Pncmesh.abis=x86_64 -Pncmesh.rustProfile=debug
```
