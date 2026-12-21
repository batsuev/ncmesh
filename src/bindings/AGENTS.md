# `src/bindings` Guidelines (N-API, Node & Python)

## Enforced Invariants (`mesh-napi/`, `node/`, `python/`)

- Sync `node/{index.d.ts,index.cjs,index.mjs}` with `mesh-napi/src/lib.rs` exports and
  JSON schemas.
- `node/index.cjs` prefers `target/release` over `target/debug`; set `MESH_NAPI_PATH` when
  testing a debug addon so a stale release binary cannot shadow it.
- Keep `?query` URI redaction (`redact_uri_for_diag` in `mesh-napi/src/lib.rs`) so invite
  secrets never leak into diagnostics.
- In Python (`python/src/lib.rs`, `python/ncmesh/__init__.py`), enforce `allowed_peers` on
  `accept()`, raise `PyValueError` on bad inputs, and keep `MeshClient.aclose()`.
- Discard finished tunnel workers before reuse. Retry UDP receive errors with backoff.
  Resolve local relay stop only after the socket has been released.

- `browser/webrtc-relay.mjs` writes the relay's SDP answer. Keep the channel options, the
  shared ICE secret and the size limits in step with `src/bin/mesh-relay/src/webrtc.rs`.

- `browser/peer.mjs` and `peer.d.mts` wrap `mesh-wasm/src/lib.rs`. Keep the `Host` methods
  in step with `src/shared/mesh/rust/browser.rs`. The app owns storage: never add a default
  that persists, and never resolve `put` early.
- `make browser` builds the npm package `@normacore/mesh-browser`. Keep the version in its
  `package.json` equal to the workspace version, and list new files in `files`.

## Known Gaps (Do Not Assume)

- `mesh-napi/src/napi_sys.rs`: `promise_from_oneshot` blocks libuv threads via
  `rx.blocking_recv()` (no TSFN bridge).
- `mesh-napi/src/lib.rs`: `extern "C"` entrypoints lack `catch_unwind`; no
  `napi_add_env_cleanup_hook` is registered for Worker/Electron reloads.
- `python/src/lib.rs` / `python/ncmesh/__init__.py`: `MeshStream.close()` only clears
  `self._stream = None`. `_native` registers an `atexit` hook (`_shutdown_runtime`) that
  detaches the GIL and drains the Tokio runtime before `Py_FinalizeEx()` so background
  worker threads cannot race interpreter teardown.

## Local Verification

- Node debug: `cargo build --locked -p mesh-napi`, then
  `MESH_NAPI_PATH=target/debug/libmesh_napi.dylib node --test src/bindings/node/test.mjs`
  (`.so` Linux, `mesh_napi.dll` Windows); Python via `make test-python`.
- Browser peer: `make test-wasm`.
