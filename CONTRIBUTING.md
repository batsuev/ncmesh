# Contributing to Mesh

Run commands from the repository root. Use Rust 1.99 with rustfmt and Clippy,
a C11 toolchain, CMake and Make. The Node tests require Node.js 18 or newer.
Install Ninja and Clang with the sanitizer runtimes for the C tests. Network
tests start local UDP and TCP listeners on loopback.

| Command | Scope |
| --- | --- |
| `make build` | All workspace packages in debug mode |
| `make release` | Optimized peer, relay and end-to-end runner |
| `make fmt` | Rust formatting |
| `make lint` | Formatting check and Clippy with warnings denied |
| `make test` | Rust tests, peer processes and Node bindings |
| `make test-c` | C tests with address and undefined behavior sanitizers |
| `make check` | Lint and both test suites |
| `cargo test --locked -p mesh-relay --test relay_node` | Live relay routing, failover and transport policies |

For a routing change, exercise the affected path with a real pair of peers.
The [network simulator](parts/mesh/sim/README.md) covers separate subnets,
NAT, UDP blocking and packet loss.

For changes to C contracts or implementations, run
`make -C parts/mesh/shared/mesh smoke` to check the Frama-C proofs and their
assumptions. For changes to the protocol models, run
`make -C parts/mesh/shared/mesh symbolic`. The [core guide](parts/mesh/shared/mesh/README.md#running-the-checks)
lists the proof tools and expected runtimes. These jobs run separately from
`make check`.

Describe the observable behavior, compatibility impact and checks you ran.
When reporting proof results, include the targets and counts. Keep private
keys, state directories, invite URLs and generated files out of patches.
