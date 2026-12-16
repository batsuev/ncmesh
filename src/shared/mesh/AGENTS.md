# `src/shared/mesh` Guidelines (C11 Core, FFI & Rust Runtime)

## C11 Core & FFI

- Zero dynamic allocation in C11; never pass `NULL` to `memcpy`/`memcmp` when `len == 0`
  (UBSan / Frama-C RTE).
- Register added/renamed `.c`/`.h` files in **both** `build.rs` (`C_SOURCES`/`HEADERS`)
  and `Makefile` (`SRC`/`HDR`).
- Mirror FFI structs, `mesh_status`, and constants in `rust/sys.rs` with `_Static_assert`
  checks in `rust/ffi_check.c` (`src/control.h` for tables); sync ACSL (`src/*.c`,
  `include/mesh/*.h`) and Tamarin (`proofs/*.spthy`).
- Return fallible errors above C/protobuf limits (`> 24` spans, `> MESH_UDP_CAP`); note
  `sha384`/`hmac_sha384` (`rust/lib.rs`) still panic (`.expect`) above `u32::MAX`/`INT_MAX`.
- `Hub` (`rust/lib.rs`) needs contiguous `Vec<sys::mesh_link>` for C `mesh_hub`; preserve
  explicit `mesh_crypto_wipe` on growth, `remove_peer`, and `Drop`.

## Rust Runtime (`rust/service.rs`, `rust/stream.rs`, `rust/store.rs`, `rust/dns.rs`)

- `MeshService::run_loop` backpressures lifecycle `MeshEvent`s via `pending_event` +
  `event_tx` reserve (so `MeshStreamMux` keeps session boundaries); only
  `MeshEvent::MessageReceived` drops when full.
- Retain `outbound_enrolls` until `EnrollDatagramKind::Reply` passes `enroll_key_check`;
  keep discovery backoff, `O(1)` query lookup, and `canonicalize_socket_addr` relay hints.
- `MeshStream::poll_flush`/`poll_shutdown` wait until writes send and `FIN` is ACKed;
  reserve sends via `reserve_stream_batch`. Prioritize `immediate_ctrl`, guard
  `peer_rwnd_segs` with `current_ack`, drop post-`FIN` data, keep fast-retransmit
  idempotent (`!needs_send`), and prune closed `peer_waiters`.
- `DurableStore` (`rust/store.rs`) locks `.store.lock` via `mesh_ffi_try_lock_fd`
  (`flock(LOCK_EX|LOCK_NB)`) and publishes `.crypto_seed` via `0600` temp -> `write_all` ->
  `fsync` -> `hard_link` + dir `fsync` (no fallback).

## Known Gaps (Do Not Assume)

- `src/session.c` (`mesh_slot_open`): checks deadline, `mesh_record_decode`, and `cap`
  before `mesh_verify_begin`, **not** `role`/replay (`mesh_replay_commit` is post-AEAD);
  `mesh_node.failures` counts all AEAD attempts (`DEFAULT_VERIFY_HORIZON`).
- `rust/service.rs`: `observe_path` and `observe_close` still `.await` `peer_tx.send(...)`.
- `rust/stream.rs`: sets `zero_rwnd_advertised` on `!st.ack_dirty` (even with no ACK sent)
  and lacks bounded backoff/deadline on responsive `rwnd=0` stalls.
- `rust/store.rs`: `read_exact_seed_file` only warns on non-`0600` perms; `.pub`/`.meta`/
  `.seq`/`.floor` use plain `fs::read` without `O_NOFOLLOW`.

## Local Verification

- `cargo test --locked -p ncmesh` and `make test-c` (Frama-C/Tamarin in
  [CONTRIBUTING.md](../../../CONTRIBUTING.md)).
