# Contributing to Mesh

Run commands from the repository root. Use Rust 1.99 with rustfmt and Clippy,
Go 1.26 or newer, a C11 toolchain, CMake and Make. The Node tests require Node.js 18 or newer.
The Python binding tests require Python 3.10 or later with venv and pip.
Install Ninja and Clang with the sanitizer runtimes for the C tests. Network
tests start local UDP and TCP listeners on loopback.

| Command | Scope |
| --- | --- |
| `make build` | All workspace packages in debug mode |
| `make release` | Optimized peer, relay and end-to-end runner |
| `make fmt` | Format Go, Rust and protobuf sources with gofmt, rustfmt and clang-format |
| `make lint` | Formatting, go vet, Go module consistency and Clippy with warnings denied |
| `make test` | Rust tests, Go peers, peer processes, Python, Node and browser bindings |
| `make test-python` | Build and install the Python package into `target/python-test`, then test real loopback streams |
| `make browser` | Browser peer in `target/browser`. Needs `clang` with the wasm32 target and `rustup target add wasm32-unknown-unknown` |
| `make test-wasm` | C suite as WebAssembly and the browser peer against native peers. Also needs `lld` |
| `make test-browser` | WebRTC relay client in headless Chrome or Firefox, if one is installed |
| `make test-go` | Pure Go peer against loopback Go and Rust peers and the UDP/TCP relay |
| `make test-go-parity` | Go race detector and cgo differential tests against the C archive |
| `make test-c` | C tests with address and undefined behavior sanitizers |
| `make check` | Runs `make lint`, `make test`, `make test-c` and `make test-go-parity` |
| `make test-sim` | Run the [regression list](src/sim/scripts/regressions.txt) and Rust library suites in isolation, then move a live peer between two LANs and back |
| `make protobuf` | Regenerate the bundled Gremlin codecs and Rust bindings from [the schemas](protobufs/mesh/) |
| `make protobuf-go` | Regenerate the Go codecs with the pinned Gremlin Go compiler |
| `make protobuf-py` | Regenerate the simulator’s Python relay messages using Gremlin |
| `make prove-protobuf` | Check generated readers and writers using the Gremlin proof drivers |
| `cargo test --locked -p mesh-relay --test relay_node` | Live relay routing, failover and transport policies |

The root Go module runs public API tests in `src/sim/go`. The peer in
`src/shared/meshgo` has its own `go.mod` for library consumers. Register new
modules with `go work use ./path/to/module` and add them to the Go directories
in `.github/dependabot.yml`. The Go targets read `go.work` to check every
module. Running `go test ./...` at the root alone skips nested modules.
Use `GOWORK=off go test ./...` in a module directory to test it independently.

For a routing change, exercise the affected path with a real pair of peers.
The [network checks](src/sim/AGENTS.md) map each change to a test. The
[simulator guide](src/sim/README.md) explains the options and expected results.

Describe the observable behavior, compatibility impact and checks you ran.
When reporting proof results, include the targets and counts. Keep private
keys, state directories, invite URLs and temporary build files out of patches.

## Proofs

For changes to C contracts or implementations, run
`make -C src/shared/mesh smoke` to check the Frama-C proofs and their
assumptions. To check just the three C path scoring functions, run
`make -C src/shared/mesh smoke WP_FCT=mesh_path_loss_update,mesh_path_score_ms,mesh_path_wins`.
Run `make -C src/shared/mesh prove-relay-reports` for the scoped C checks on
relay reports, including the packet readers and Bind and Forward encoders.
Run `make -C src/shared/mesh prove-trunk` for the hop envelopes, Trunk
framing and transit step.
For changes to the protocol models, run
`make -C src/shared/mesh symbolic`. The [core guide](src/shared/mesh/README.md#running-the-checks)
lists the proof tools and expected runtimes. Run the PR proofs with
`make -C src/shared/mesh symbolic SYMBOLIC_MODELS="enroll introduction handshake neighbor trunk handover" TAMARIN_RTS="-N2 -M5G"`. These proofs run
separately from `make check`.

## GitHub checks

Pull requests and pushes to `main` run the Rust, Go, Python and Node suites on Linux
x86-64, Linux ARM64 and macOS ARM64. Linux x86-64 also runs lint, Go/C parity, the C
sanitizers, simulator configuration checks and `make test-sim` under Docker.
The enrollment job checks public-ID admission, private introductions and
session secrecy. A separate Tamarin step checks relay authentication and trunk frames.
A counterexample or unfinished proof fails the job. The slow
mobile profile, six-phase lab and remaining proof suites run separately.

Two Windows x86-64 jobs run in [the workflow](.github/workflows/ci.yml). The store job
builds `mesh-node` and tests seed publication and store permissions. For Rust and Go it
checks creation, repair of inherited and explicitly modified directory permissions,
rejection of junctions and file symlinks, preservation of existing external seed directory
permissions, stale seed cleanup, and the single-writer lock, including its release when the
holder is killed. The loopback job runs the `ncmesh` library tests, the `mesh-relay` unit
and integration tests, and the pure Go peer tests over loopback sockets. The job does not run
the Go and Rust interoperability tests, the Python and Node bindings, the C proofs or the
simulators.

The `mobile-targets` job in [the workflow](.github/workflows/ci.yml) runs the `ncmesh`
library tests as 32-bit Linux (`i686-unknown-linux-gnu`) and builds and links `ncmesh`
(library and unit test binary via `cargo test --no-run`) for Android
(`aarch64-linux-android`, `armv7-linux-androideabi`, and `x86_64-linux-android` with the
runner's NDK at API level 24) and iOS (`aarch64-apple-ios`, `aarch64-apple-ios-sim`, and
`x86_64-apple-ios` on macOS at deployment target 15.0). The `freebsd` job boots a FreeBSD
14 x86-64 VM, builds `mesh-node` and `mesh-relay`, and runs the `ncmesh` library tests
and `mesh-relay` tests.

The dependency audit checks `Cargo.lock` on dependency changes, pushes to
`main` and every Monday. Dependabot checks Go, Cargo, pinned GitHub Actions and
the simulator base image weekly. Add an npm entry when the Node package
first takes an external dependency.
