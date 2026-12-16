# ncmesh

ncmesh connects Rust, Python, Node.js and Go applications over encrypted
peer-to-peer links. A public `ncmesh://` ID locates a peer. To pair for the
first time, send a private two-key address through a trusted channel.
Paired peers can reconnect by ID.

| Language | API | What you can build |
| --- | --- | --- |
| [Rust](src/shared/mesh) | `MeshService`, `MeshStreamMux` | Tokio peers with messages and bidirectional streams |
| [Python](src/bindings/python) | `MeshClient` | asyncio clients and servers on virtual ports |
| [Node.js and Electron](src/bindings/node) | `MeshClient`, `startLocalRelay` | Local TCP tunnels, invites, peer status and embedded relays |
| [Go](src/shared/meshgo) | `Endpoint`, `net.Conn`, `net.Listener` | Pure Go peers with messages and bidirectional streams |

Send a best-effort message of up to 8 KiB or open an ordered byte stream
that retransmits missing data.

Peers can connect directly over UDP without a relay. They can also discover
each other through relays and switch paths as latency and probe loss change.
A route can use up to four relays over UDP or TCP. A fast relay can beat
a direct link, and two clean links can beat a lossy shortcut. See
[path selection](src/shared/mesh/README.md#path-selection) for the scoring
rules. Use `--relay-only` to disable direct connections and direct address hints.

Use hostnames or IPs for UDP relays, TCP fallback and direct hints. A domain
can return multiple addresses. ncmesh refreshes them every 60 seconds and keeps
the last successful answer in memory if a lookup fails.

## Try it locally

Install Rust 1.99 or later, a C11 compiler and CMake. Run the following
commands from the repository root.

```sh
cargo build --locked -p mesh-node -p mesh-relay -p mesh-test
./target/debug/mesh-test --scenario subprocess-e2e
```

The test starts two peers and a relay on loopback, exchanges messages and
checks that the peers switch to direct UDP. To run the processes yourself,
follow the [two-peer example](src/bin/mesh-node/README.md#run-two-peers-on-loopback)
or [connect two relays](src/bin/mesh-relay/README.md#running-two-federated-relays).

## Use the Rust crate

Use a path dependency on `src/shared/mesh` to build from this checkout.
For the 0.1.0 release, use the following dependency in `Cargo.toml`.

```toml
[dependencies]
ncmesh = "0.1.0"
```

[MeshService](src/shared/mesh/rust/service.rs) manages connections and messages.
Use one state directory per identity and keep `.crypto_seed` private.
[MeshStreamMux](src/shared/mesh/rust/stream.rs) opens Tokio byte streams
over the same connections.

## Use Go

The [native Go peer](src/shared/meshgo) exposes `net.Conn`, `net.Listener`
and best-effort messages. It builds with `CGO_ENABLED=0` and uses the same
packet schemas as the C core. Run the [example](src/shared/meshgo/example_test.go)
from the workspace root with Go 1.26 or later.

```sh
CGO_ENABLED=0 go test -run ExampleEndpoint -v ./src/shared/meshgo
```

Import `github.com/norma-core/ncmesh/src/shared/meshgo` as `ncmesh`.
The [Go guide](src/shared/meshgo/README.md) covers admission, discovery and streams.

## Use Python

In a virtual environment with Python 3.10 or later, run
`python -m pip install ./src/bindings/python`. The [asyncio package](src/bindings/python)
opens and accepts virtual streams using the same Rust service.

## Use Node.js or Electron

Build the private [`@normacore/mesh-node` package](src/bindings/node) from
source with Node.js 18 or later and the Rust toolchain above.

```sh
cargo build --locked -p mesh-napi
node --test src/bindings/node/test.mjs
```

Use `src/bindings/node/index.mjs` for ES modules or
`require('./src/bindings/node')` for CommonJS. The package includes
[TypeScript declarations](src/bindings/node/index.d.ts) and loads the
Rust Node-API addon. Use `connectTunnel(tunnel.normfsListenAddr)` or
`connectTunnel(tunnel.webListenAddr)` for a local `net.Socket` with
`TCP_NODELAY` enabled. For framed messages, group header and payload writes
with `socket.cork()` and `socket.uncork()`.

## Development

- Run `make check` for lint, integration tests and C sanitizers.
- Run `cargo run --release --locked -p mesh-bench` for loopback benchmarks.
- See the [packet schema](protobufs/mesh/packet.proto), [protocol guide](src/shared/mesh/README.md)
  and [test and proof commands](CONTRIBUTING.md).

[MIT License](LICENSE)
