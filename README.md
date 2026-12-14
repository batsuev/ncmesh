# Mesh

Mesh connects peers over encrypted direct UDP links and relay paths. Each peer
has a stable identity and a shareable `mesh://` address. Applications can send
messages or open independent, ordered byte streams over the same session.

Peers can connect directly without a relay. When they need help finding each
other, they can start through a relay and probe a direct route. A UDP or TCP
relay path can stay active if it performs better. Use `--relay-only` to disable
direct links and suppress direct address hints.

## Try it locally

Install Rust with Cargo, a C11 compiler and CMake. The full workspace uses
Rust 1.99. From the repository root, run the loopback test with two peer
processes and a relay.

```sh
cargo build --locked -p mesh-node -p mesh-relay -p mesh-test
./target/debug/mesh-test --scenario subprocess-e2e
```

The test creates temporary identities, exchanges messages, and checks that
the peers can switch from the relay to direct UDP. Run all eight scenarios
with `./target/debug/mesh-test --scenario all`.

To connect two peers directly, follow the [peer guide](parts/mesh/bin/mesh-node/README.md).
For a multi-hop setup, see [running two federated relays](parts/mesh/bin/mesh-relay/README.md#running-two-federated-relays).

## Use the Rust crate

Build the library alone with `cargo build --locked -p mesh`. A Rust project
next to this repository can use it as a local dependency.

```toml
[dependencies]
mesh = { path = "../mesh/parts/mesh/shared/mesh" }
```

Start an endpoint with `mesh::service::MeshService`. Use a separate state
directory per identity and keep its `.crypto_seed` private. For Tokio byte
streams, pass the service handle and event receiver to
`mesh::stream::MeshStreamMux::new`.

## Repository layout

| Path | Contents |
| --- | --- |
| [parts/mesh/shared/mesh](parts/mesh/shared/mesh/) | Rust crate, C11 protocol core, tests and proof models |
| [parts/mesh/bin](parts/mesh/bin/) | Peer, relay, end-to-end runner and benchmarks |
| [parts/mesh/bindings](parts/mesh/bindings/) | Rust Node-API addon and JavaScript package with TypeScript declarations |
| [parts/mesh/clients](parts/mesh/clients/) | Reserved directories for desktop, mobile and shared client code |
| [parts/mesh/sim](parts/mesh/sim/) | Container lab for NAT, packet loss and route changes |
| [protobufs/mesh](protobufs/mesh/) | Reserved for future schemas |

## Development

`make build` builds the workspace. `make check` runs formatting, Clippy, Rust
tests, the multi-process scenario, Node tests and the C sanitizer suite.
See [Contributing](CONTRIBUTING.md) for prerequisites and focused checks.
The [protocol guide](parts/mesh/shared/mesh/README.md) describes the wire
formats, proof coverage and limitations.

Licensed under the [MIT License](LICENSE).
