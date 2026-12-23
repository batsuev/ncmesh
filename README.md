# ncmesh

Encrypted peer-to-peer messages and byte streams for Rust, Python, Node.js
and Go. Peers connect directly over UDP or through up to four relays over UDP
or TCP, and switch to the [better path](src/shared/mesh/README.md#path-selection)
as conditions change.

A public `ncmesh://` ID locates a peer. To pair for the first time, share
your private two-key address through a trusted channel. Anyone with a copy
can pair until you change identities. Paired peers can reconnect by ID.

| Language | API | Install |
| --- | --- | --- |
| [Rust](src/shared/mesh) | `MeshService`, `MeshStreamMux` | `cargo add ncmesh` |
| [Go](src/shared/meshgo) | `Endpoint`, `net.Conn`, `net.Listener` | Import `github.com/norma-core/ncmesh/src/shared/meshgo` |
| [Python](src/bindings/python) | `MeshClient` | From source |
| [Node.js and Electron](src/bindings/node) | `MeshClient`, `startLocalRelay` | From source |

Browsers can reach a relay over [WebRTC](src/bindings/browser). A page can
run a full peer, built from the same C and Rust code as WebAssembly.

On the wire, UDP traffic has the shape of QUIC and TCP traffic the shape of
TLS 1.3, so a firewall that allows HTTPS lets it through. This shape is not
the encryption: the mesh session inside is.

Use one state directory per identity and keep its `.crypto_seed` private.

## Try it locally

Install Rust 1.99 or later, a C11 compiler and CMake. Run these commands
from the repository root.

```sh
cargo build --locked -p mesh-node -p mesh-relay -p mesh-test
./target/debug/mesh-test --scenario subprocess-e2e
```

This starts two peers and a relay on loopback, exchanges messages and checks
that the peers switch to direct UDP. To run them yourself, start
[two peers](src/bin/mesh-node/README.md#run-two-peers-on-loopback) or
[two relays](src/bin/mesh-relay/README.md#running-two-federated-relays).

## Documentation

- [Protocol, security and proofs](src/shared/mesh/README.md)
- [Running a relay](src/bin/mesh-relay/README.md)
- [Browser voice rooms example](examples/browser-voice/README.md)
- [Development and tests](CONTRIBUTING.md)
- [Benchmarks](src/bin/mesh-bench/README.md)

[MIT License](LICENSE)
