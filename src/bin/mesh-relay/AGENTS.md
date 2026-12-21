# `src/bin/mesh-relay` Guidelines (Relay & Federation)

## Enforced Invariants (`src/lib.rs`, `src/federation.rs`, `src/webrtc.rs`)

- Avoid new scans on ingress. Authenticate every `TRUNK_FORWARD` hop envelope (never
  source-IP-only UDP), and block unauthenticated eviction of live bridges/return paths.
- Isolate per-key replay windows on `AuthenticatedNeighbor` (`rx` and
  `previous: Option<(ReceiveKey, u64)>`, `ReceiveKey.key: Secret<32>`) so old-epoch frames
  cannot advance/lock out the new epoch; keep `cookie_secret`/`tx_key`/receive keys in
  `Secret<N>`.
- Keep a verified `AuthInit` in `pending_neighbors` until the dialer uses the new key. It
  must not change routes or reserve an ID. A different path never displaces a live one,
  because a relay in the middle can forward the first frame too.
- Canonicalize (`canonicalize_socket_addr`) and scope-check gossip endpoints relative to
  peer scope, preserving loopback tests (`tests/relay_node.rs`).
- Keep `fed_ticker` unconditional; track TCP/trunk workers under one owner with bounded
  shutdown join, and couple split reader/writer halves to cancel siblings and free permits.
- Keep control and data keys and replay windows separate. Reserve both frames and
  charge both envelopes for a split packet. Reserve outbox capacity for control work.
- Never limit hellos by their unproven source. Keep the reply stateless and no larger
  than the request. After the cookie, bound work per source and globally, with separate
  capacity for seeds and current neighbors.
- Keep direct neighbors ahead of indirect graph keys. When the table is full, evict from
  the neighbor with the largest share. Remove stale endpoint mappings and retire silent TCP sockets before redial.
- Refresh table counts on the maintenance tick even with statistics logging disabled.
  Back off transient socket errors and propagate fatal listener errors.
- A UDP listener takes each packet out of its QUIC cover before `handle_datagram` and
  puts the cover back in `send_to_peer` (`ncmesh::cover`). Answer a greeting without
  per-client crypto state, at a bounded rate, with a reply no larger than the request.
  Send every datagram `Outgoing::datagrams` yields: a packet may leave in two parts.
  Drop a plain datagram before it touches the flow table. Close a TCP client that does
  not open with a ClientHello. A client counts as connected after its handshake, inside
  a timeout. When `--tls-cert`/`--tls-key` are configured on `--tcp-listen`, peek the
  `ClientHello`: connections carrying the native cover HMAC tag enter `cover::tls_accept_hello`,
  and all other TLS clients fall through to real TLS 1.3 + HTTP/WebSocket (`src/ws.rs`,
  answering non-WS HTTPS requests with `404` and rejecting federation packets on WS).
- Run DTLS and SCTP only in the `src/webrtc.rs` worker. WebRTC clients choose the ICE
  password, so STUN proves nothing about the source. Keep the admission rate and the
  send allowance until SCTP opens, pin one address before SCTP sends its cookie, and never
  reassign an address while its connection lives. Reject federation packets on data channels.
  The shared certificate's private key is public on purpose. Never treat it as identity, and
  change it only together with the hash in `src/bindings/browser/webrtc-relay.mjs`.

## Known Gaps (Do Not Assume)

- Table counts can lag a tick. The C relay still scans slots for some path and
  circuit lookups. Bulk limits reserve capacity but do not reorder the outbox.

## Local Verification

- `cargo test --locked -p mesh-relay` and `cargo test --locked -p mesh-relay --test relay_node`.
- WebRTC: `cargo test --locked -p mesh-relay --test webrtc`, then `make test-browser`.
