# Mesh Agent Guidelines

## Subsystem Routing

Read the scoped guide before editing its subtree; see [CONTRIBUTING.md](CONTRIBUTING.md)
for `make` targets, toolchains, and Frama-C/Tamarin proofs:

| Scope | Guide | Covers |
| --- | --- | --- |
| `src/shared/mesh/` | [src/shared/mesh/AGENTS.md](src/shared/mesh/AGENTS.md) | C11 core, FFI, `MeshService`, `MeshStream`, `DurableStore`, proofs |
| `src/bin/mesh-relay/` | [src/bin/mesh-relay/AGENTS.md](src/bin/mesh-relay/AGENTS.md) | Relay forwarding, federation trunks, gossip, TCP workers |
| `src/shared/meshgo/` | [src/shared/meshgo/AGENTS.md](src/shared/meshgo/AGENTS.md) | Pure-Go peer (`CGO_ENABLED=0`), `GOWORK=off`, C11 parity |
| `src/bindings/` | [src/bindings/AGENTS.md](src/bindings/AGENTS.md) | `mesh-napi` (N-API/libuv), Node wrapper, Python PyO3 binding |
| `src/sim/` | [src/sim/AGENTS.md](src/sim/AGENTS.md) | Isolated Docker and Podman tests, TCP handover, Go path tests |

## Boundaries & Codegen

- Work from repo root; track `Cargo.lock` and keep `src/shared/mesh` (`ncmesh`) standalone
  (no sibling, app-runtime, or CLI deps).
- C11 owns wire codecs/protocol state; Rust owns sockets, storage, and async runtime.
  Update `src/shared/mesh/rust/sys.rs`, `src/shared/mesh/rust/ffi_check.c`, and
  `src/shared/mesh/src/control.h` for C ABI/layout changes.
- Never hand-edit generated protobuf codecs (`src/shared/mesh/gremlin/*`,
  `src/shared/mesh/rust/protobuf/generated.rs`, `src/shared/meshgo/internal/wire/*`,
  `src/sim/python/{control,packet,relay,session}.py`); edit `protobufs/mesh/` with borrowed
  fields and run `make protobuf`, `make protobuf-go`, or `make protobuf-py`
  (`GREMLIN_DIR`/`GREMLIN_PY_DIR` for C/Rust/Python).
- Keep `AWSLC_SRC` in `src/shared/mesh/Makefile` synced with `aws-lc-sys` in `Cargo.toml`.
- Register new Go modules in `go work use` and `.github/dependabot.yml`; keep
  `src/shared/meshgo` passing `CGO_ENABLED=0`/`GOWORK=off` and run `make test-go-parity`.
- Transport parity: direct UDP works without relays; relay-only emits no direct probes/hints;
  sync 1,200 B `MESH_UDP_CAP`, relay overhead, and `rwnd` across C, Rust, and Go.
- Cover: native peers and relays always send UDP in a QUIC shape and TCP in a TLS 1.3
  shape (`rust/cover.rs`, `meshgo/cover.go`). Keep the two files byte for byte in step.
  Read plain packets too and answer them plainly. Send the plain form as well to an
  address that never answers the cover, and dial a relay plainly after a failed TLS
  handshake. Peers and relays older than the cover depend on all three.

## Engineering Principles

- **Bounded resources**: Cap queues, tables, buffers, and waiters with deterministic eviction
  or backoff; never spin on transient I/O errors.
- **Centralized settings**: Keep hard-coded caps, buffer/channel/batch sizes, timeouts, and
  limits in a dedicated per-subsystem settings/config file (never inline in logic), exposed
  via context-scoped accessor functions/methods (e.g., per-peer/per-stream) so constants
  can evolve into config, backend, or test overrides without changing call sites.
- **Plane isolation**: Keep ingress `O(1)` (no table scans, bulk PQ crypto, or `fsync` on
  hot/JS loops); isolate unauthenticated staging from authenticated state.
- **Fail fast**: Check lengths, bounds, and auth before AEAD/PQ crypto or global budgets;
  canonicalize (IPv4-mapped IPv6) and scope-check peer endpoints before dialing.
- **Atomic transitions**: Verify and reserve before mutating/clearing pending state; prefer
  crash-atomic `0600` temp -> `fsync` -> publish + dir `fsync` (see subtree gaps).
- **Lifecycle & secrets**: Track tasks under one owner with bounded drain and idempotent
  close; wipe secrets on drop/realloc/exit and keep keys/invites/state out of logs/commits.

## Verification

- Start with the focused test from the scoped guide, then run `make check` for the
  workspace. It includes lint, loopback and binding tests, C sanitizers and Go/C parity.
  Lint includes `GOWORK=off go mod tidy -diff` and `python3 -BS src/sim/python/test_wire.py`.
- For peer, relay or routing changes, follow the [network checks](src/sim/AGENTS.md)
  even when no simulator files changed. Container tests run separately.
- For C or protocol changes, select the [proof targets](CONTRIBUTING.md#proofs).
  Check the [native Windows job](CONTRIBUTING.md#github-checks) for store changes.
- Add deterministic regression tests (no sleeps) for the failure mode(s) touched.
- Report executed checks and skipped proofs; run `git diff --check` and `git status`.
