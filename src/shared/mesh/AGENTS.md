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

- A full event queue must never pause `MeshService::run_loop` intake, timers or commands.
  `MeshEvent::MessageReceived` drops. `LifecycleBacklog` keeps each peer's last close and
  what followed it, bounded by the peer table, and delivers them before any later message
  (so `MeshStreamMux` keeps session boundaries). Keep observer events ordered in
  `pending_peer`. Bound the observer backlog and terminate a lagged feed after
  its ordered prefix. Keep packet intake and probes independent of the observer.
- Keep TCP checks per socket. Local writes cannot reset the response deadline.
  Re-register after reconnect and discard writes for the old registration.
- Retain `outbound_enrolls` until `EnrollDatagramKind::Reply` passes `enroll_key_check`;
  keep discovery backoff, `O(1)` query lookup, and `canonicalize_socket_addr` relay hints.
- `MeshStream::poll_flush`/`poll_shutdown` wait until writes send and `FIN` is ACKed;
  reserve sends via `reserve_stream_batch`. Prioritize `immediate_ctrl`, guard
  `peer_rwnd_segs` with `current_ack`, drop post-`FIN` data, keep fast-retransmit
  idempotent (`!needs_send`), and prune closed `peer_waiters`.
- End a session only through `end_session`, so the mux resets that peer's streams and
  tombstones. After a session replacement keep `confirm_peer` probes running until a record
  on the new session answers. Keep stream ID starts random per run.
- End a silent session only after enough unanswered pings, measured from the first one, so
  a clock jump cannot close it. The core runs one path probe at a time, and backups
  can be dead too. So ping every known path at once, then probe the first that answers.
  When a silent peer is heard again, probe the path it used instead.
- `rust/cover.rs` wraps every socket write and unwraps every read. The cover is a shape
  for filters, never a trust or security boundary. A datagram is `MESH_UDP_CAP` plus the
  short header, so size socket buffers with `cover::UDP_DATAGRAM_CAP`. Bound the flow
  table and the greeting rate. A reply to a greeting is never larger than the greeting.
  Senders are not authenticated: a datagram that arrives never adds to the flows this
  side opened (it goes to the small `strangers` table), and replies have a budget apart
  from greetings. A greeting goes again, at a growing interval, until the address
  answers: a filter may want one before it passes anything.
  A packet goes whole until probe answers show the path is narrower, then in two parts
  of at most `cover::BASE_DATAGRAM`. An answer reports the largest datagram seen, so
  loss alone never splits packets: on a full link two parts fare worse than one.
  Start a pair of probes only with a packet over that size, and keep first parts in
  their own small table: senders are not authenticated.
- Record a zero window only on a sent ACK. Back off probes and bound stalled writes
  even if the peer keeps replying with a zero window.
- Lock `.store.lock` and sync the complete seed before publishing without replacement.
  Prefer anonymous staging on Linux. Hold the seed directory lock while a named seed
  staging file exists. Without exclusive rename or hard links, rename only under that lock.
  Remove interrupted seed files under the same lock, and other state files under
  `.store.lock`. Keep the staging names in step with `src/shared/meshgo`. On Windows protect new state at creation and
  restore the private DACL on the state root and `peers` through validated directory
  handles. Preserve the ACL of any existing external seed directory.

## WebAssembly (`rust/browser.rs`, `rust/browser/`, `rust/service/browser.rs`)

- A page runs the same `MeshService` and `MeshStreamMux`. Use `crate::rt` for tasks, timers
  and sockets there, never `tokio::spawn` or `tokio::time`. Tokio has no runtime in a page.
- `src/backend_wasm.c` and `src/backend_awslc.c` implement `crypto.h` on the same AWS-LC
  release. Change them together, with the source list in `build.rs` and `Makefile`.
- A browser peer is always `relay_only`. WebRTC relays use Tier-2 UDP paths (`Relayed`,
  `is_tcp: false`) and WebSocket (`wss://`) relays use Tier-3 TCP paths (`RelayedTcp`,
  `is_tcp: true`), so dial preference, dial grace, quality sampling, failover and standby
  follow the native rules. Put a counter in storage before using it.

## Known Gaps (Do Not Assume)

- `src/session.c` (`mesh_slot_open`): checks deadline, `mesh_record_decode`, and `cap`
  before `mesh_verify_begin`, **not** `role`/replay (`mesh_replay_commit` is post-AEAD);
  `mesh_node.failures` counts all AEAD attempts (`DEFAULT_VERIFY_HORIZON`).
- `rust/store.rs`: `read_exact_seed_file` only warns on non-`0600` perms; `.pub`/`.meta`/
  `.seq`/`.floor` use plain `fs::read` without `O_NOFOLLOW`.

## Local Verification

- `make test-wasm` after changes to the service, streams, crypto or FFI.
- `cargo test --locked -p ncmesh` and `make test-c` (Frama-C/Tamarin in
  [CONTRIBUTING.md](../../../CONTRIBUTING.md)).
