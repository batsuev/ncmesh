# `src/shared/meshgo` Guidelines (Pure-Go Peer)

## Enforced Invariants

- Keep builds passing with `CGO_ENABLED=0` and `GOWORK=off` (no root-module imports),
  preserving 1,200 B MTU and relay-only rules (zero direct probes/hints).
- Treat `src/shared/mesh` (C11) as the wire/state oracle; verify protocol changes with
  `make test-go-parity` (`parity_test.go`, `-tags mesh_c_test -race`) and `make test-go`.
- In `openLimited` (`record.go`), `r.Number == 0` **is valid** (every session's first
  packet; `s.seen[n%1024] == n+1` accepts `0`). Do not reject zero record numbers (unlike
  16-byte enrollment nonces in C11 `enroll.c`; `enrollment.go` does not reject zero yet).
- Keep the 256-entry event channel non-blocking. Drop messages when it is full, but keep
  each peer's last close and what followed it, at most `MaxPeers` peers. Wipe derived keys via `clear(...)`.
- Clear `p.closed` in `disconnect`. After a session replacement keep `confirmPeer`
  probes running until a segment on the new session answers.
- Keep the ping and `PeerTimeout` defaults in step with Rust's `Liveness`. Count any record
  on the current session as alive, on any path.
- `cover.go` gives every UDP datagram a QUIC shape and every TCP relay connection a
  TLS 1.3 shape, as `rust/cover.rs` does. Size UDP buffers with `coverDatagram`. Never
  send or read a plain packet, and never dial a relay plainly. Split, join and probe
  as Rust does.
- Bound TCP reads and writes. Reset registration on reconnect. Keep probes independent
  of discovery queries and test timeouts with `testing/synctest`.
- Publish only a synced, complete seed without replacement. Follow the seed directory
  lock, staging names and cleanup rules in [`src/shared/mesh`](../mesh/AGENTS.md). Reject symlinked seed and
  lock files. On Windows protect new state at creation and restore the private
  DACL on the state root and `peers` through validated directory handles.
  Preserve the ACL of any existing external seed directory.

## Known Gaps (Do Not Assume)

- `flight.go`: M1 and M2–M4 share one `e.fragments` map (cap 128); `e.budget--` runs
  before `completeFlight` peer lookup.
- `link.go`: `Hints` refresh overwrites `p.learned` without retaining active relays.
- `relay.go` still has no separate cap for dynamic TCP dialers.
- The Go peer does not hold back UDP to an address whose TCP relay cannot be reached
  (`rust/service/hold.rs`).
- The Go peer does not keep a TCP relay whose connection stalled as a last resort
  (`Standby` in `rust/service.rs`), and does not yet do learned proactive replacement
  or UDP socket rebinding (`rust/service/handover.rs`), though it echoes circuit
  hand-over tokens on `Bind`.
- `endpoint.go`/`stream.go`: concurrent `Endpoint.Close()` can return before `e.wg.Wait()`/
  `.store.lock` release; aborted streams stay in `l.pending` until `Accept()`.

## Local Verification

- From `src/shared/meshgo`, run `CGO_ENABLED=0 GOWORK=off go test -count=1 ./...`
  and `CGO_ENABLED=1 GOWORK=off go test -race -count=1 ./...`.
- Run `make protobuf-go` from the root after schema edits.
