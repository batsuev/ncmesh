# ncmesh Voice — Encrypted Browser Group Voice Rooms

Zero-dependency browser web app for post-quantum encrypted group voice calls over `ncmesh` supporting **2 to 32 participants** (scaling cleanly past 8 speakers with zero extra media server), deployable either as static files or as a **single self-contained `.html` file**.

## Architecture

- **Mesh transport:** Runs `@normacore/mesh-browser` (WASM) directly over existing `mesh-relay` `wss://` or `webrtc://` nodes. Every peer-to-Host link is encrypted, authenticated, and replay-protected directly by `ncmesh` (`ML-KEM-768` + `ML-DSA-65` + AEAD + padded QUIC/TLS cover) — no redundant JS crypto layer.
- **Topology (Star / Host Fan-Out):**
  - The room creator's browser acts as the Star Host.
  - Each speaker uploads a **single** datagram per 20 ms voice frame to the Host (**O(1) speaker upload**, ~32 kbps Opus with VAD/DTX, 0 kbps when silent) with a compact 12-byte routing header (`senderSlot`, `seq`, `codec`, `level`).
  - The Host verifies the authenticated peer's `senderSlot` (strict anti-spoofing) and forwards the frame over each other participant's encrypted `ncmesh` session.
  - **Automatic Host failover:** If the Host closes their tab, the surviving participant with the lowest `joinSeq` deterministically promotes to Host and surviving peers reconnect automatically.
- **Audio Engine:**
  - `AudioWorklet` capture (20 ms frames, RMS level meter, hangover VAD, Mute & Push-to-Talk) and per-peer adaptive jitter-buffer mixer with `tanh` soft clipping.
  - Uses native **WebCodecs Opus 48 kHz** (DTX + in-band FEC, ~60–90 B/packet) with automatic fallback to pure-JS **G.711 µ-law 16 kHz** (320 B/packet), so every frame fits inside a single unfragmented `ncmesh` datagram (`<= 1,024 B`).
- **Pinned short links & Room Locking:** Hosts automatically publish a ~112-char pinned short link (`https://mymesh.dev/#call=<43-char-secret>.<43-char-host-key-pin>`) over unmodified `mesh-relay` nodes using AES-256-GCM + SHA-256 host-key pinning (compatible with `https://mymesh.dev` and `examples/android-voice/`), alongside the full self-contained `ncmesh-voice:?...` invite key. Clicking **Lock Room** stops short-link rendezvous and rejects new joins; unlocking mints a fresh call link.
- **Native Android Phone API interop (`examples/android-voice/`):** Supports direct 1-to-1 calling over stream port `7401` (`ncmesh-call:?v=1...` call cards). Paste an Android device's call card to ring its native Android Telecom `ConnectionService`, or toggle **Accept incoming calls** in the browser lobby to receive calls directly from Android.

## Deployment

### Multi-File PWA Web App (Recommended for Web Hosting)

Builds a clean static PWA folder (`.html`, `.css`, `.js`, `manifest.json`, `icon.svg`, `worklet.js`, and raw `mesh/ncmesh_bg.wasm` — `.mjs` renamed to `.js` for universal nginx/CDN `nosniff` MIME compatibility):

```bash
make voice-app
# Output: target/voice-app/
```

Upload `target/voice-app/` to any HTTPS static host (GitHub Pages, Cloudflare Pages, S3, Nginx, Caddy). Installable to Home Screen on iOS and Android.

### Single-File HTML Variant

Build a single standalone `ncmesh-voice.html` containing all HTML, CSS, JS, AudioWorklet, and `ncmesh_bg.wasm`:

```bash
make voice
# Output: target/voice/ncmesh-voice.html
```

Every `Mesh CI` run on Linux also publishes it as the `ncmesh-voice-html` workflow artifact.

> **Note:** Browsers require a secure context (`https://` or `http://localhost`) for microphone (`getUserMedia`) and `AudioWorklet` access.

## Local Dev Server

```bash
make browser
node examples/browser-voice/serve.mjs --port 8080
```

Open `http://127.0.0.1:8080/` in two or more browser tabs.

## Tests

```bash
node --test examples/browser-voice/voice.test.mjs
```
