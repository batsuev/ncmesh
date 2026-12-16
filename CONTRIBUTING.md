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
| `make test` | Rust tests, Go peers, peer processes, Python and Node bindings |
| `make test-python` | Build and install the Python package into `target/python-test`, then test real loopback streams |
| `make test-go` | Pure Go peer against loopback Go and Rust peers and the UDP/TCP relay |
| `make test-go-parity` | Go race detector and cgo differential tests against the C archive |
| `make test-c` | C tests with address and undefined behavior sanitizers |
| `make check` | Lint and all test suites |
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
The [network simulator](src/sim/README.md) covers separate subnets,
NAT, UDP blocking and packet loss.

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
lists the proof tools and expected runtimes. These jobs run separately from
`make check`.

Describe the observable behavior, compatibility impact and checks you ran.
When reporting proof results, include the targets and counts. Keep private
keys, state directories, invite URLs and temporary build files out of patches.

## GitHub checks

Pull requests and pushes to `main` run the Rust, Go, Python and Node suites on Linux
x86-64, Linux ARM64 and macOS ARM64. Linux x86-64 also runs lint, Go/C parity, the C
sanitizers and simulator configuration checks. The full container lab and
proof suites run separately.

The dependency audit checks `Cargo.lock` on dependency changes, pushes to
`main` and every Monday. Dependabot checks Go, Cargo, pinned GitHub Actions and
the simulator base image weekly. Add an npm entry when the Node package
first takes an external dependency.
