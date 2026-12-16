# `src/shared/meshgo` Guidelines (Pure-Go Peer)

## Enforced Invariants

- Keep builds passing with `CGO_ENABLED=0` and `GOWORK=off` (no root-module imports),
  preserving 1,200 B MTU and relay-only rules (zero direct probes/hints).
- Treat `src/shared/mesh` (C11) as the wire/state oracle; verify protocol changes with
  `make test-go-parity` (`parity_test.go`, `-tags mesh_c_test -race`) and `make test-go`.
- In `openLimited` (`record.go`), `r.Number == 0` **is valid** (every session's first
  packet; `s.seen[n%1024] == n+1` accepts `0`). Do not reject zero record numbers (unlike
  16-byte enrollment nonces in C11 `enroll.c`; `enrollment.go` does not reject zero yet).
- Keep the 256-entry event channel non-blocking and wipe derived keys via `clear(...)`.

## Known Gaps (Do Not Assume)

- `flight.go`: M1 and M2–M4 share one `e.fragments` map (cap 128); `e.budget--` runs
  before `completeFlight` peer lookup.
- `link.go`: `Hints` refresh overwrites `p.learned` without retaining active relays.
- `relay.go`: TCP `pump` has no read-idle timeout; dynamic TCP dialers are uncapped.
- `identity.go`: `.crypto_seed` uses direct `O_CREATE|O_EXCL` write and `os.Lstat` ->
  `Open` (no atomic temp -> publish or `O_NOFOLLOW`).
- `endpoint.go`/`stream.go`: concurrent `Endpoint.Close()` can return before `e.wg.Wait()`/
  `.store.lock` release; aborted streams stay in `l.pending` until `Accept()`.

## Local Verification

- `cd src/shared/meshgo && CGO_ENABLED=0 GOWORK=off go test -race -count=1 ./...`
  (`make protobuf-go` after `.proto` edits; see [CONTRIBUTING.md](../../../CONTRIBUTING.md)).
