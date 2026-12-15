# ncmesh

ncmesh provides encrypted peer-to-peer communication for Rust and Go. Each peer
has a stable identity and a shareable `ncmesh://` address.

Send a best-effort message of up to 8 KiB or open an ordered byte stream
that retransmits missing data.

Peers can connect directly over UDP without a relay. They can also discover
each other through relays and switch paths as latency and probe loss change. A route
can use up to four relays over UDP or TCP. [Path selection](src/shared/mesh/README.md#path-selection)
favors the lowest combined cost. Use `--relay-only` to disable direct
connections and direct address hints.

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

Add `ncmesh` to `Cargo.toml`.

```toml
[dependencies]
ncmesh = "0.0.3"
```

[MeshService](src/shared/mesh/rust/service.rs) manages connections and messages.
Use one state directory per identity and keep `.crypto_seed` private.
[MeshStreamMux](src/shared/mesh/rust/stream.rs) opens Tokio byte streams
over the same connections.

## Use Go

The [native Go peer](src/shared/meshgo) exposes `net.Conn`, `net.Listener`
and best-effort messages. It builds with `CGO_ENABLED=0` and uses the same
packet schemas as the C core. See the [Go examples and checks](src/shared/meshgo/README.md).

## Use Python

In a virtual environment with Python 3.10 or later, run
`python -m pip install ./src/bindings/python`. The [asyncio package](src/bindings/python)
opens and accepts virtual streams using the same Rust service.

## Development

- Run `make check` for lint, integration tests and C sanitizers.
- Run `cargo run --release --locked -p mesh-bench` for loopback benchmarks.
- See the [packet schema](protobufs/mesh/packet.proto), [protocol guide](src/shared/mesh/README.md)
  and [test and proof commands](CONTRIBUTING.md).

[MIT License](LICENSE)
