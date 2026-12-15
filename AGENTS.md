# Mesh development

## Ownership

- Work from the Cargo workspace root. The reusable `ncmesh` crate lives in
  `src/shared/mesh`. Keep it usable as a path dependency without
  sibling repositories, app runtimes or CLI dependencies.
- The C11 core owns wire codecs and protocol state transitions. Rust owns
  sockets, persistence, async services and stream scheduling. Keep parsing
  rules in one place. A C ABI change also needs the Rust declarations in
  `rust/sys.rs`, layout checks in `rust/ffi_check.c` and wrapper tests.
- Use the root Go module for repository tools and integration tests. Give
  reusable Go libraries their own module and register each with `go work use`.
  Keep each module independently buildable with `GOWORK=off`.
- The native Go peer lives in `src/shared/meshgo`. Keep normal builds usable
  with `CGO_ENABLED=0`. Use the test-only `mesh_c_test` bridge to compare
  protocol changes with the C core and run `make test-go` for live interop.
- Keep command-line tools under `src/bin`, language adapters under
  `bindings` and apps under `clients`. Put client code in `clients/shared`
  once multiple apps use it. The app directories are placeholders.
- Maintain schemas in `protobufs/mesh` with named Packet fields and enums.
  Do not use `oneof`. Document each message, direction and field constraints in
  the schema. Run `make fmt` for four-space indentation and aligned fields.
  Regenerate with `make protobuf`, `make protobuf-py` and `make protobuf-go`.
  Run `make check`. Keep packet fields borrowed for the lifetime of the input.
- Track `Cargo.lock`. The AWS-LC include path in the core build script is
  versioned. Check both the Cargo and standalone C builds when changing it.

## Behavior to preserve

- Direct UDP must work with zero relays. Also cover relay bootstrap, switching
  to a faster path, and recovery after a path fails. In relay-only mode, check
  that peers send neither direct probes nor direct address hints.
- Check wire changes against the 1,200-byte UDP limit, relay overhead and
  the stream receive window. Keep the C and Rust constants in sync.
- Use temporary state directories for tests. Keep identity seeds, invite
  secrets and peer metadata out of logs, fixtures and commits.

## Verification

Run the smallest relevant test during development, then `make check` for
a workspace change. See [CONTRIBUTING.md](CONTRIBUTING.md) for individual
targets and the separate Frama-C and Tamarin commands. Report which checks
ran and any skipped proof work. Inspect `git diff --check` and the file list
before committing.
