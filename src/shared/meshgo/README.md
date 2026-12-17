# ncmesh for Go

`github.com/norma-core/ncmesh/src/shared/meshgo` is a native Go peer.
It uses Gremlin Go codecs generated from the [wire schemas](../../../protobufs/mesh).
The library builds with Go 1.26 and `CGO_ENABLED=0`. It uses Go's ML-KEM-768,
CIRCL's ML-DSA-65 and ChaCha20-Poly1305 from x/crypto.

## Try it locally

Run the loopback example from this directory.

```sh
CGO_ENABLED=0 go test -run ExampleEndpoint -v .
```

The [example](example_test.go) uses two ephemeral UDP ports on loopback.
Each endpoint can dial and listen at the same time. The virtual port selects
a service, independently of the UDP port. The predefined ports are
`ncmesh.PortNormFS` (1) and `ncmesh.PortWeb` (2).

```go
import ncmesh "github.com/norma-core/ncmesh/src/shared/meshgo"
```

- Open one `ncmesh.Endpoint` per identity. Keep its state directory private
  and close the endpoint on shutdown. `ID()`, `PublicKey()` and `Address()`
  expose the public identity. `Address()` always returns `ncmesh://<id>`.
- `Listen(port)` returns a `net.Listener`. Both `Accept` and
  `Dial(ctx, uri, port, direct...)` yield a `net.Conn` with deadlines.
  Use `conn.RemoteAddr().(ncmesh.Addr).ID` for the authenticated caller.
  The dial context covers connection setup. Set deadlines for subsequent I/O.
  Call `conn.(*ncmesh.Conn).CloseWrite()` to send EOF and keep reading.
- `Connect(ctx, uri, direct...)` establishes the session without a stream.
  `SendMessage(id, data)` and `SendBatch(id, messages)` send best-effort
  messages of 1–8,192 bytes each. A message that encodes a valid stream
  segment is reserved for the stream multiplexer.
- Drain `Events()` for `PeerConnected`, `PeerMigrated`, `MessageReceived` and
  `PeerClosed`. When the 256-entry queue is full, messages are
  dropped. Each peer's last close and the connection or migration after it
  wait for room, with earlier changes merged into them. Use
  `PeerStatus(id)` or `AllStatuses()` to inspect current paths and RTTs.
  `RekeyPeer(id)` starts a replacement handshake. `ClosePeer(id, reason)`
  sends an authenticated one-byte reason and closes the peer's streams.
  Streams survive a rekey. If the peer restarted instead, its old streams
  fail once the replacement session is up.

## Admission and persistence

For first pairing, have one endpoint call
`PrivateAddress(includeEndpoints)`. Send the returned URI
through a trusted private channel. The other endpoint passes it to
`Dial` or `Connect`. The two keys are the only credential. The URI is
permanent and anyone who has it can pair at any time. Keep it out of logs.

For preconfigured peers, use `ContactKeys()` as the private
`PeerConfig.PublicKey` on each side. The default limit is 128 peers.
One authenticated identity can have up to 32 simultaneous streams.

After authentication both keys are saved under `peers/`. Bare IDs and
`ShareableAddress(true)` can then be used for reconnection. Saved
peers are authorized on later starts. Set both `IgnoreSavedPeers` and
`DisablePeerPersistence` for admission restricted to the current configuration.
These switches leave the durable sequence and replay counters in place.
`DisableAutoConnect` suppresses background dialing of saved and configured
peers. Use `SeedDir` for a separate root seed directory. Never run two writers
with the same identity. The endpoint takes an exclusive state directory lock.

## Discovery

With empty relay lists there is no public bootstrap. Supply a direct UDP
address, a peer address with hints or a shared relay. For example, to use
both transports on a single domain, include these fields in `ncmesh.Config`.

```go
Relays:    []string{"mesh.normacore.dev:443"},
TCPRelays: []string{"mesh.normacore.dev:443"},
```

`SetRelays(udp, tcp)` replaces the configured lists while running.
`AddRelay(hostPort, tcp)` extends them. Peer-specific hints are scoped to
their target. Relay and direct hostnames share DNS lookups every minute.
The resolver retains all A and AAAA answers in memory, uses those the
UDP socket can reach and either family for TCP. The default `[::]:0` listener
reaches both. Empty or failed
answers preserve the last usable set. Successful changes retire removed IPs.

`RelayOnly` disables direct peer traffic and endpoint advertisements. The
relay still sees its clients' network addresses. `DisableDirectUpgrade`
disables automatic hole punching while leaving explicit direct connections
available. [Path selection](../mesh/README.md#path-selection)
prices each percentage point of smoothed probe loss at 5 ms. A healthy path
changes only after two better paired scores and a return-path challenge.
Timers are configurable through `Config.Timers`.

When a path report is available, `status.RelayHops[0].Incoming` describes
the peer's link into its first relay. The values are `RelayWebRTC`, `RelayUDP`,
`RelayTCP` and `RelayUnknown`. `status.Transport` describes the link on this
side. The hop list is empty for direct or unreported paths.

A silent peer is pinged on direct and relayed paths. After 10 seconds without
an answer its session ends, `PeerClosed` is delivered and its streams return
`ErrDisconnected`. Set `Timers.PeerTimeout` to change the limit. Peers with
automatic connection enabled are redialed.

## Interoperability checks

Run these commands at the repository root.

| Command | What it checks |
| --- | --- |
| `make test-go` | Pure Go builds and live streams against the Rust endpoint through its Python binding, direct UDP and the Rust UDP/TCP relay. Also exercises federated relays, shared state across restarts, invites and 8 KiB messages in both directions. |
| `make test-go-parity` | Race detector and a test-only cgo bridge to the C core. Checks identity, M1–M4 in both roles, all seven record types, replay handling, TCP framing, fragments, chunks, invite tags, stream grammar and path scoring. |
| `make protobuf-go` | Regenerate the four Gremlin codecs from the shared schemas using the pinned Go tool. |

The Go implementation owns its socket, timers, congestion control and
persistence. Tests compare wire behavior and observable results. Scheduling,
error values and acceptance of noncanonical encodings can differ. The Go
decoder requires canonical messages and accepts an explicit zero packet
version. The C proofs do not cover the Go implementation. Relay service
and federation remain in [mesh-relay](../../bin/mesh-relay).
