# `src/bin/mesh-relay` Guidelines (Relay & Federation)

## Enforced Invariants (`src/lib.rs`, `src/federation.rs`)

- Keep client slot ingress `O(1)`, authenticate every `TRUNK_FORWARD` hop envelope (never
  source-IP-only UDP), and block unauthenticated eviction of live bridges/return paths.
- Isolate per-key replay windows on `AuthenticatedNeighbor` (`rx` and
  `previous: Option<(ReceiveKey, u64)>`, `ReceiveKey.key: Secret<32>`) so old-epoch frames
  cannot advance/lock out the new epoch; keep `cookie_secret`/`tx_key`/receive keys in
  `Secret<N>`.
- Canonicalize (`canonicalize_socket_addr`) and scope-check gossip endpoints relative to
  peer scope, preserving loopback tests (`tests/relay_node.rs`).
- Keep `fed_ticker` unconditional; track TCP/trunk workers under one owner with bounded
  shutdown join, and couple split reader/writer halves to cancel siblings and free permits.

## Known Gaps (Do Not Assume)

- `flush_federation_io` (`src/lib.rs`) calls `bridges.active_count` (`O(N)` scan); control
  and data share one 64-seq replay window, and split chunks charge 1x PPS for 2 frames.
- `hello_work`/`auth_work` (`src/federation.rs`) debit global windows without per-source
  caps (only `inbound_hs` has a per-IP/subnet cap); `outbox` is a flat `Vec` with no
  control priority or general atomic multi-chunk enqueue.
- `relay_pks` eviction can lock out direct neighbors; `neighbor_by_ep` can keep orphan
  entries across restarts.
- `spawn_outbound_tcp_trunk` (`src/lib.rs`) holds `reader` across the 800 ms
  `TCP_TRUNK_RECONNECT_DELAY`; TCP `accept()` uses a fixed 250 ms error sleep and UDP
  `recv_from` errors have no backoff.

## Local Verification

- `cargo test --locked -p mesh-relay` and `cargo test --locked -p mesh-relay --test relay_node`.
