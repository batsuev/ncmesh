# ncmesh

ncmesh provides a post-quantum peer-to-peer secure channel. Each peer has a
self-certifying 48-byte identity. Peers can communicate over direct UDP or use
up to four relays over UDP or TCP. An ID can be public. To pair, one peer
takes its private address, which contains its verification and encapsulation
keys, and shares it through a confidential, authenticated channel. The caller derives
the target ID from its verification key and sends its own two keys in an
encrypted introduction. Both peers save the contact after authentication.
A `.contact` file contains both keys and must stay private. The public
`identity.pub` contains only the verification key.

The private address stays the same for a given identity. Treat every copy
as sensitive. Anyone who has it can pair at any time, and only a new identity
revokes it. An ID alone does not allow pairing.

The [protobuf schemas](https://github.com/norma-core/ncmesh/tree/main/protobufs/mesh) define the network messages.
Generated Gremlin C readers borrow byte fields from the original packet. TCP
uses the same datagrams with a canonical varint length prefix.

The signed-KEM session profile uses a four-flight handshake
(ML-KEM-768, ML-DSA-65), ChaCha20-Poly1305 records, and rekeying by replacing
the whole session with a freshly authenticated one.

## Rust interface

```toml
[dependencies]
ncmesh = "0.4.1"
```

```rust
use ncmesh::service::MeshService;
use ncmesh::stream::MeshStreamMux;
```

The `ncmesh` crate builds the C11 core against AWS-LC. Each endpoint derives a
signing and decryption keys in separate domains from `.crypto_seed`. The [durable store](https://github.com/norma-core/ncmesh/blob/main/src/shared/mesh/rust/store.rs)
persists peers and sequence state, and the [address module](https://github.com/norma-core/ncmesh/blob/main/src/shared/mesh/rust/address.rs)
handles `ncmesh://` URIs and private addresses.

[MeshService](https://github.com/norma-core/ncmesh/blob/main/src/shared/mesh/rust/service.rs) manages discovery, peer connections and path
selection. Paired peers reconnect by ID using their saved keys. [MeshStreamMux](https://github.com/norma-core/ncmesh/blob/main/src/shared/mesh/rust/stream.rs) provides reliable, ordered byte
streams over the same session as [chunked messages](https://github.com/norma-core/ncmesh/blob/main/src/shared/mesh/rust/chunk.rs) of 1 to
8,192 bytes.

### Relay names and DNS

```rust
use ncmesh::service::MeshServiceConfig;
let mut config = MeshServiceConfig::new("state", "[::]:0".parse()?);
config.set_relays(&["pool.example:47620".into()], &["pool.example:443".into()])?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

The service looks up names asynchronously and repeats the lookup 60 seconds
after each pass using the system resolver. It keeps all distinct addresses
in memory. UDP uses the family of the bound socket and TCP accepts either
family. An empty answer, an error or a five-second timeout preserves the last
successful answer. If the first lookup fails, discovery retries while other
routes continue working. Removing an address from a successful answer retires
it unless another configured name or literal still supplies it.

Peer addresses can include `?direct=node.example:1234&relay=pool.example:47620`
and `&tcp=pool.example:443`. Names in those addresses are scoped to that peer.
Shared addresses retain the names so recipients can follow DNS changes.

The [peer](https://github.com/norma-core/ncmesh/blob/main/src/bin/mesh-node/README.md) and [relay](https://github.com/norma-core/ncmesh/blob/main/src/bin/mesh-relay/README.md)
guides cover local use and deployment. The [test runner](https://github.com/norma-core/ncmesh/blob/main/src/bin/mesh-test/README.md)
exercises direct links, relay upgrades and fallback. The [benchmarks](https://github.com/norma-core/ncmesh/blob/main/src/bin/mesh-bench/README.md)
compare protocol costs and end-to-end throughput.

## Ephemeral UDP ports

Set the UDP listen port to `0` to let the OS choose an available port. Read
the assigned port from `handle.local_addr().port()`. The same socket carries
direct traffic and UDP relay traffic. A NAT may assign another external port.

If both peers restart on new ports, give either peer a fresh reachable
address with `handle.connect_address(address).await?` or use a common relay
for discovery. A saved peer ID alone cannot locate a new address. The direct
route is promoted in the peer store after the session authenticates it.

## Networks that punish UDP

Some networks answer a UDP datagram to an address by dropping everything to
that address for a while, TCP included, and start the time again with each
further datagram. A peer that kept asking the UDP relay would never reach
the TCP relay on the same address.

So while a TCP relay cannot be reached and its address has left the peer's
UDP requests unanswered for 3 seconds, the peer sends no UDP to that
address: for 15 seconds at first, then twice as long after each new
failure, up to 5 minutes. After each hold the peer asks over UDP again and
waits for the answer before it holds anything back anew, so UDP that works
is never held back for longer than one hold. One datagram from the address
ends this. A peer with only UDP relays, or whose TCP relay connects,
is not affected. A relay host that was down is asked over UDP again only
when the current hold ends; its TCP relay is redialled all the time. The Go
peer does not do this yet.

## Networks that cut off a connection

Some networks let one TCP connection carry only so much and then drop
everything on it without closing it. A new connection to the same relay
works, and stalls the same way.

When a TCP relay connection stops carrying data and has to be given up,
that relay is a last resort for 30 seconds: no session moves to it while
another path works. Each further stall within as long again after that
doubles the time, up to 10 minutes. A connection that the relay closes is
not a stall. The Go peer does not do this yet.

## Path selection

Peers compare the active path and one alternate using authenticated
round-trip probes. Each score is the measured RTT plus 5 ms per percentage
point of smoothed probe loss. Each reply or two-second timeout contributes
1/16 of the new loss estimate. A timeout counts only against its path.
This estimates failed round trips, including excessive delay. It cannot
distinguish which direction dropped a packet or reveal TCP retransmissions.

When both sets have alternatives, peers take turns sampling a direct
address and a relay circuit. Each set rotates independently. The normal
interval is three seconds. A first win schedules the same comparison
250 ms after both replies arrive. A new discovery result respects this
delay so the peer can reply to both probes again.

The challenger must save at least 8 ms and 15% in two consecutive
comparisons, then pass a return-path challenge. A tie keeps the current
path. Direct UDP and UDP or TCP relays compete under the same rule. A
comparison in which the active path loses its probe and the alternate
answers counts too, with the active path priced by its loss and its last
round trip: a path that loses half of its probes would otherwise seldom
complete two comparisons in a row.

Each side keeps its own loss record and sees only some of the loss. When
the other side moves the session to a path this side prices higher, this
side takes its word and prices the two paths as equal, so that it does not
move the session back at once.

An outage is not packet loss. When the session has to leave a path as
silent, or moves back to a path whose last probes were lost, the probes
lost in that row are taken out of the path's record. Probes lost in a row
are otherwise counted like any other, however many.
Before a session exists, bootstrap uses configured addresses and discovery.
If the peer lacks sampling support, keep a healthy path. A dead path can
still fail over without waiting for two successful comparisons.

Each relay advertises the same loss penalty added to its smoothed trunk RTT.
Routing uses the higher of the two advertised costs for a link and sums the
link costs along each feasible route. The lowest total wins within three
inter-relay hops (four relays). Fewer hops break a tie. Presence and lookup
messages take minimum-hop control routes to up to three HRW directory
replicas, preferring distinct advertised subnets.

The Rust service and relay call the C functions `mesh_path_loss_update`
and `mesh_path_score_ms`. The service uses `mesh_path_wins` for the
switching threshold. The [C contracts](include/mesh/mesh.h) cover these
calculations. The [Go tests](../meshgo/parity_test.go) compare the independent
Go calculations against C. These checks do not prove network convergence
or the behavior of the complete route search.

### Observing the selected route

`MeshHandle::peer_status` and `all_statuses` report the selected transport,
the latest measured RTT in milliseconds and smoothed probe loss in basis
points when measured. Loss counts missed round trips, including timeouts.
An unsampled path has no loss estimate.

For a relayed path, `relay_trace.links()` lists the short relay IDs in order
from the peer towards this endpoint. Use `relay_trace.client_transport()`
for the link from the peer into the first relay. It can be WebRTC, UDP or
TCP. An older report with no TCP bit cannot distinguish WebRTC from UDP
and yields `Unknown`. Each later link records the UDP or TCP trunk.
The local transport supplies the last link and nearest relay address.
The return route can differ. Go exposes `RelayHops[i].Incoming`, Python
`relay_hops[i][1]` and Node and browser clients `relayHops[i].incoming`.
Values are `webrtc`, `udp`, `tcp` and `unknown`.

A relay advertises support in the high bit of the cookie generation. The
client echoes the generation and requests reports in its own Bind. That
preference applies to deliveries to this circuit until the next Bind or
expiry. Clients can connect through relays without this capability, and
receivers that omit the request get the original Forward fields only.

Relays attach reports only to READY, READY_ACK, PATH_CHALLENGE and
PATH_RESPONSE. Application data and stream ACKs carry zero trace bytes.
A busy circuit can change routes without changing its endpoints. The Rust
peer sends a path check after 10 seconds without a report, or 15 seconds
on the other side. Go already checks the active path. The receiver uses
a report only on the active circuit after authenticating the inner record.
A missing, incomplete or malformed report leaves the path unknown.
Relays can misreport their own path. These IDs are for diagnostics and
carry no authority. The additional fields leave the four handshake flights and
the 1,200-byte limit unchanged.

### Event delivery and stream completion

Drain the ordinary `MeshService` event queue continuously. When it fills,
the service drops new message events but keeps serving every peer. Each
peer's last close and the connection or migration after it wait until the
receiver makes room. Earlier changes for that peer are merged into them.
Messages are dropped until the waiting events are delivered, so none can
arrive ahead of a session boundary.

A local or remote close, a peer that stops answering, or hard expiry delivers
`MeshEvent::PeerClosed` and resets that peer's open streams. Rekeying an
active session preserves the streams.

Both ends ping a silent peer, on direct and relayed paths. With the default
timers pings start after 2 seconds of silence and repeat every 250 ms. After
3 seconds the peer tries another relay if it knows one. After 3 seconds
without an answer to those pings, the side that dials also offers the peer
one new handshake over the newest path a relay reports, in case the peer
restarted. When the silent peer enrolls again, the side that dials offers a
handshake to where that came from at once. An enrollment is not
authenticated, so that handshake is an extra one: the one over a relay
still follows 3 seconds later if the peer stays silent. The
session in use stays until the new one is complete. After 10 seconds of
silence the peer ends the session, which resets the streams, and redials if `auto_connect` is
set. An outage longer than that closes streams even if the peer comes back.
Set `peer_timeout` to change the limit, and `direct_keepalive_interval` to
ping less often. After a suspend the peer still gets time to answer.

A peer can also restart and reconnect before its old session expires. After
every session replacement, both ends probe their existing streams until the
peer answers. A rekeyed peer acknowledges the probe. A restarted peer no
longer knows the stream and resets it, even if the stream was idle. Each run
starts at a random stream ID so that new streams do not collide with old ones.

On a Rust `MeshStream`, `flush()` waits for the peer to acknowledge the
bytes written so far. `shutdown()` also waits for acknowledgement of the
write half's FIN. The peer application may still have unread bytes.
Keep the mux running until shutdown completes. If a peer keeps advertising
a zero receive window without accepting queued bytes, the stream times
out after about 30 seconds. Probe replies alone do not extend the wait.
Rust and Go use authenticated record order for receive window updates on
each stream. Delayed data can still fill a gap without changing a newer window.

Hosts that log connections can call `MeshService::start_observed`. It
returns the handle, ordinary events, peer events and worker. Give the
ordinary events to the stream mux. Drain peer events independently, even
while waiting on handle commands. A slow observer does not pause packet
intake or path probes. The observer channel and its backlog each hold 512
events. If both fill, the observer receives the queued events in order and
then reaches EOF. Use `MeshHandle::all_statuses` to refresh current state.
Drop the receiver to stop observing. The ordinary event receiver still
needs to drain session changes so the mux can preserve connection boundaries.

`PeerEvent::Active` captures the selected path at connection, migration
and any change to the reported hops. It also reports the first authenticated
data on a replacement TCP socket for the selected path. In that case the
relay and circuit can be unchanged. A received close preserves the
peer's code, including zero. Local close, an unanswered peer and hard expiry produce
`PeerEvent::Closed` with no peer code. Raw messages cannot displace
these events. Use the status snapshot for measurements.

## Using it

A `mesh_link` is one peer. It does no I/O and has no clock: the caller owns
the socket and passes a monotonic time in milliseconds.

```c
mesh_node_init(&node, own_pk, boot_id, 64, 20, 1u << 20, now);
mesh_link_init(&link, seed, own_pk, peer_pk, stored_floor);

for (;;) {
    if (mesh_link_connect_due(&link, now))            /* side A only */
        mesh_link_connect(&link, next_seq(), path, path_len, now);
    while (mesh_link_poll(&link, out, &n, now) == MESH_OK)
        send(fd, out, n, 0);
    if (a datagram arrived &&
        mesh_link_receive(&node, &link, in, got, path, path_len, pt, sizeof pt,
                          &pt_len, reply, &reply_len, &event, now) == MESH_OK) {
        if (event == MESH_LINK_FLOOR) store(link.floor);   /* before the next poll */
        if (event == MESH_LINK_DATA)  use(pt, pt_len);
        if (reply_len) send(fd, reply, reply_len, 0);
    }
}
mesh_link_send(&link, out, sizeof out, &n, payload, len, now);
```

The side with the smaller identity (A) is the only one that starts a
handshake, so it must know the other side's address. Two numbers must be on
disk before they are used: the handshake sequence A passes to
`mesh_link_connect`, and `link.floor` on side B when `MESH_LINK_FLOOR` is
reported. `tools/mesh-demo.c` is the complete version of the loop above.

When one socket serves several peers, keep an array of `mesh_link`s and a
shared `mesh_entry` pool for incoming M1 reassemblies, and pass each arriving
datagram to `mesh_hub_receive` instead of `mesh_link_receive`. It dispatches
records by session id, cookies and flights 2–4 by route and handshake nonce,
and completed M1s by association, returning the link index in `*which` (or
`MESH_NO_LINK` for probes and incomplete M1s). On an unconnected socket,
`mesh_link_poll_to` and `mesh_link_route` return the encoded route for each
outgoing datagram (decoded back into addresses and ports with
`mesh_path_decode`), and a route change on an active session is validated with
`PATH_CHALLENGE` / `PATH_RESPONSE` before `MESH_LINK_MIGRATED` switches the
active route. For `MESH_PATH_HOLD_MS` after
a switch a record on another route starts no challenge: the peer sent it before
it followed, and it may arrive late on the old route.

## What is implemented

`include/mesh/mesh.h` is the interface: plain C11 with no allocation and no
I/O. Cryptographic primitives are reached only through the functions of
`include/mesh/crypto.h`, implemented in `src/backend_awslc.c` on AWS-LC. `make awslc` builds it from the source cargo
downloaded for `aws-lc-sys`.

The signing key is a 32-byte ML-DSA-65 seed. A link keeps its own copy until
`mesh_link_wipe`; the lower-level handshake functions take it per call.

| Part | Contents |
|---|---|
| Bytes | Big-endian integers, bounded compare and copy |
| Canonical tuple | `E(x1..xn)` encode and schema-checked decode |
| Handshake datagrams | PROBE, COOKIE and FRAGMENT headers, fixed fragment geometry |
| Admission | Flight commitment, fragmenting, bounded reassembly of one flight, canonical path encode and decode, cookie generations, cookie issue and check, a work budget |
| Handshake flights | M1 to M4 encode and shape checks, transcript values, signed and MACed inputs |
| Records | The encoded prefix through the sealed field length is authenticated as AEAD associated data |
| DATA envelope | Up to 19 bytes of metadata and 1,024 payload bytes per Chunk |
| Handshake | Identities and roles, and the four steps of each side up to a shared session id and root |
| Retransmission | Cached answer for an exact copy of an answered flight, at most three times; a send timer with doubling waits under a fixed deadline; wiping an attempt |
| Keys | `K(secret,label,context)` on HKDF-SHA-384, root `.crypto_seed` subkey derivation (`mesh_seed_derive` under `"mesh.signing.mldsa65.v1"`), per-direction record keys and IVs |
| Sealed records | Seal and open with ChaCha20-Poly1305 over the record header |
| Link | One peer end to end: the pending attempt, one reassembly, the timers, active/probed routes (`PATH_CHALLENGE` / `PATH_RESPONSE`), side-B `REKEY_REQUEST` signalling, authenticated `CLOSE` teardown (`mesh_link_close` / `MESH_LINK_CLOSED`), and the sessions, driven by `mesh_link_receive` and `mesh_link_poll` / `mesh_link_poll_to` |
| Hub | Several peers on one socket: dispatch by session id, route and association, and a per-route pool of M1 reassemblies (`mesh_hub_receive`) |
| Relay & multi-hop trunks | Cookie-gated bindings, rate limits and up to four relays. Base headers use at most 26 bytes for Forward and 37 for Trunk. Optional hop fields use at most 36 bytes on activation and path checks. DATA keeps the full payload budget. |
| Decentralized enrollment | 182-byte Probe and Cookie, five authenticated 1,035-byte Push packets carrying one sealed introduction. |
| Stream multiplex | Variable overhead up to 40 bytes, at most 984 payload bytes per segment (936 B sent to fit in one inter-relay trunk frame) and a 64-slot SACK window. |
| Session | Current, candidate and previous sessions; READY activation; rekey with a grace period; deadlines and budgets |
| Replay window | Accept each record number at most once within the last 1,024 |
| Counters | Send-number allocation, failed-verification budgets |

A shape check or header decode is syntax only. `mesh_session_open` is the
call that accepts a record: it selects the session, authenticates, commits the
record number and applies the session's rules in one step.

## Evidence

**Proof scope.** The C core has ACSL contracts for Frama-C/WP. Run
`make prove` for the core and `make prove-protobuf` at the workspace root
for Gremlin’s reader obligations and available writer contracts. Gremlin
omits writer contracts for some nested messages, including the general
Packet writer. The C Bind, Forward and Trunk encoders use the child writer and
Gremlin length prefixes to build a single-child Packet. Tests compare their
bytes with the general writer.

Run `make prove-trunk` to check Trunk encoding, decoding and the transit
step, plus the C wrappers for Control and Authenticated. The wrapper
contracts rely on Rust supplying live input slices and a separate output
allocation. The relay authenticates each hop in Rust. Trunk packets over
1,120 bytes travel in two authenticated pieces within the 1,200-byte MTU.

Run `make prove-relay-reports` for a narrower check of the C code around
relay reports. It covers the packet readers, Bind and Forward framing,
report selection, cookie checks, slot initialization and the C wrappers for
Bind, Forward and Trunk. The proofs rely on the contracts of called functions.
They do not establish Rust memory safety or the end-to-end protocol.
The full C proof remains incomplete.

`make smoke` adds WP's smoke tests, which look for
contradictory preconditions and unreachable code, so that a contract cannot be
proved by being unsatisfiable.

**Tests (`make test`).** Known answers for key derivation and a sealed
record, computed independently with Python's `hashlib`, `hmac` and the
`cryptography` package; rejection of every single flipped bit of a record and
of every framing byte of a flight; round trips at the size limits; and a full
handshake between two keys, where both sides must reach the session that an
independent recomputation from the flights gives, forged flights are refused
without cancelling the attempt, and flights from another run are refused; and
the session rules: READY before data, data that overtakes READY, repeated
READY, rekey with the old session still receiving until its grace ends, stale
handshakes, deadlines at the exact boundary, and the verification budget.
For admission: known answers for the commitment, the path and a cookie;
a cookie refused for another path, node, boot, nonce or commitment and after
its generation's own deadline; fragments in any order with repeats accepted
and conflicting bytes refused; a flight that does not match its commitment
discarded whole. One test runs a whole connection as datagrams. For
retransmission: each lost flight in turn, the answer identical every time,
refusal of a fourth repeat and of anything that is not an exact copy, and
the timer at its boundaries. For the link: two links joined in memory
connect, exchange data and rekey; with one datagram in five lost they
still connect, by resending and by starting again; with everything lost the
attempt ends at its deadline after four probes; cookies and fragments from
another route are refused; a node out of work budget answers nothing. For the
hub: three parties with one socket each connect all three pairs at once, carry
data each way, rekey under concurrent traffic, cap M1 reassemblies per route
without evicting live ones, and keep an active mid-M3 handshake intact across
forged M1s, cross-route M1 replays and cross-peer nonce collisions. For path
validation: canonical route decode round-trips and tamper checks, off-path
reflection resistance, live-probe non-eviction under spoofed floods, delayed
packet anti-rollback watermarks, previous-session isolation, spoofed-source
`READY` resistance, proactive `mesh_link_probe_path` probes, and rekeying
over a migrated route. For link controls: side-B soft-limit `REKEY_REQUEST`
triggering side-A `mesh_link_connect_due` with a four-send retry cap,
previous-session isolation for `REKEY_REQUEST` and `CLOSE`, and authenticated
bidirectional `CLOSE` teardown preserving `activated` and side-B's sequence
floor.

**Demo (`make demo`).** First, three processes on the loopback interface
generate keys, connect all three pairs over unconnected UDP sockets via
`mesh_hub_receive`, exchange messages, rebind one peer's UDP socket to a fresh
ephemeral port mid-session, validate the new route with `PATH_CHALLENGE` /
`PATH_RESPONSE`, and exchange messages on the new route. Second, two processes
with no initial peer addresses discover each other and bootstrap a session
through an untrusted relay process. They exchange loopback ports in encrypted
hello messages, probe the direct route and migrate off the relay onto direct
peer-to-peer UDP. All demo datagrams use the QUIC short header.

**Symbolic models (`make symbolic`).** The pairing and session proofs use
three complementary models.

- `proofs/introduction.spthy` starts with a private transfer of the target's
  verification and ML-KEM encapsulation keys. The caller derives the target
  ID from the verification key and encrypts its own two keys in one message.
  The model treats fragments as one authenticated ciphertext. It checks
  the origin of the introduction and confidentiality of both caller keys.
  A witness shows that anyone with both target keys can reconstruct the
  admission credential. There is no independent invitation secret.
- `proofs/enroll.spthy` gives the network every node ID and even the
  verification keys at provisioning. It checks that observing a probe or
  knowing an ID cannot authorize a new peer. It models cookie return
  routability, signing subkey isolation, the ID hash check, and a permanent
  contact that several callers can use. The target saves a caller after
  checking its signature and key confirmation. The stored pin must match
  both keys in the sealed introduction. Separate traces cover
  successful pairing and reconnecting by ID with a saved two-key pin.
- `proofs/handshake.spthy` checks the four-flight session using pinned
  keys. The first flight carries a signed header. The responder makes a
  fresh encapsulation to the initiator's pinned key. The model checks mutual
  authentication, key confirmation, unique completion by the responder,
  and secrecy of the session root and directional traffic keys. It allows
  disclosure of signing keys, contacts, per-session secrets, roots and
  individual traffic keys. A witness shows that losing the initiator's
  long-term decryption key later exposes a recorded session.

These are separate symbolic proofs. They assume an ideal KEM ciphertext
hides its recipient's encapsulation key. They do not establish this property
for ML-KEM or verify the wire encoding.

`proofs/path.spthy` models post-handshake path validation over explicit routes
against source spoofing, route eavesdropping, wormhole relays and session-key
compromise, proving challenge-token secrecy, peer challenge-response
authentication, and that an off-path third-party victim route is never
activated even if session keys leak. `proofs/relay.spthy` models relay
cookie-gated relay binding, `node_id` squatting, poisoned discovery responses
and relay-to-direct path upgrades, proving relay return-routability, session
authentication and secrecy over an untrusted relay, and off-path victim safety
under poisoned discovery. It checks that an accepted Bind uses an issued
cookie generation. The network can change the reporting preference on a
valid Bind because the relay issued its cookie before the client chose
that preference. This can suppress reports or disrupt delivery to a client
that expects fixed fields. Neither choice authenticates the peer.
`proofs/handover.spthy` models relay circuit token hand-over (`mesh_relay_on_bind`
and `mesh_relay_release_path`), proving return-routability for the destination
path, off-path hijack resistance, single-use token rotation (so delayed `Bind`
messages or observers on a previous network cannot pull a circuit back),
post-release safety, and idempotent UDP retry recovery via `find_exact`.
`proofs/lifecycle.spthy` models sequence-floor
anti-rollback, node-wide multi-key AEAD verification horizons, and suspend-aware
session expiry.
`proofs/stream.spthy` models protobuf stream multiplexing (ports 1 and 2), proving per-stream and per-port data/reply authenticity and
isolation, role-parity collision freedom, tombstone duplicate-SYN rejection
(plus the negative-control witness when tombstones are omitted), and
post-close delivery blocking. `proofs/federation.spthy` models multi-hop
inter-relay federation across three relays (`Client A -> R1 -> R2 -> R3 -> Client B`),
proving OSPF Two-Way signed LSA route-hijack prevention (plus the one-way LSA
hijack negative-control witness when mutual two-way adjacency checks are
omitted), signed client-presence home-relay authenticity, strict `hop_ttl`
transit decrement and termination, and end-to-end session authentication and
secrecy across compromised relays while the decryption key remains private.

`proofs/neighbor.spthy` covers the separate relay-to-relay handshake. Each
dialer signs the listener ID and the cookie issued for its path and time
bucket. The model checks that one attempt cannot be accepted for a different
listener, path or bucket. It also checks that the listener requires a
frame authenticated with the new key and that a confirmed path must
expire before a different path can replace it. The network can forward
the frame, so confirmation alone cannot establish the dialer's location.
One exception is the listener's own dial before the peer's first frame. If
both relays dial at once, only the higher ID replaces its own dial, and only
with a confirmed session, so they cannot both give way. The model assumes
uncompromised relay keys and abstracts expiry and ID order as events. Rust
enforces the timers and rejects duplicates.

`proofs/trunk.spthy` models a receive slot in two key generations. It
checks hop authentication under an explicit key reveal rule, acceptance
at most once per slot, and a trace that uses the same sequence number
under each key. It also checks that a data frame and a control message
can use the same sequence under separate keys. The model abstracts the
bitmap, expiry and reassembly.

`proofs/observations.spthy` starts with established, independent inbound
session keys. An attacker can read the connection diagnostics and compromise
other peers on the same server. Authenticated data, path checks and closes
must originate on the target channel unless that channel's key was disclosed.
The data stays secret from an observer with another peer's key and a previous
key for the same peer. This checks record authentication independently of
replay protection and delivery. A close uses the last observation on its own
connection. A relay can replace the hop list on a genuine check.
Use the authenticated peer ID for access decisions. The hop list, socket
addresses and close codes are public diagnostics in this model.

## Running the checks

Run these commands from `src/shared/mesh`. Run `make test` and
`make smoke` before pushing a change to `src/` or `include/`, and
`make symbolic` after a change to `proofs/`.

Tools, with the versions last used:

| For | Tools |
|---|---|
| `make lib`, `make test` | a C11 compiler, CMake, Ninja, and the AWS-LC source that cargo downloads for `aws-lc-sys` (run `cargo build -p ncmesh` once, or set `AWSLC_SRC`) |
| `make prove`, `make smoke` | Frama-C 32.1 with WP, Why3 1.8.2, Alt-Ergo 2.6.3, Z3 4.16.0, cvc5 1.3.4 |
| `make symbolic` | Tamarin 1.12.0 and Maude 3.5.1 on `PATH`, or `TAMARIN=/path/to/tamarin-prover` |

Frama-C, Why3 and Alt-Ergo install with `opam install frama-c alt-ergo`; Z3
and cvc5 come from the system packages or their release pages. After
installing or changing a prover, run `why3 config detect` once.

Tamarin and Maude are single binaries from their GitHub release pages
(`tamarin-prover/tamarin-prover` and `maude-lang/Maude`). Unpack them
anywhere, for example under `build/tools`, which git ignores, and put both
directories on `PATH` for the run:

```sh
PATH=$PWD/build/tools/tamarin:$PWD/build/tools/maude:$PATH make symbolic
```

| Command | What it does | Time on 24 cores |
|---|---|---|
| `make test` | Builds AWS-LC on first use, then runs the C tests | seconds |
| `make demo` | Runs the 3-peer roaming UDP mesh and the 3-process relay-to-direct UDP demo | 2 seconds |
| `make prove` | Proves every contract and the absence of runtime errors | about 40 minutes |
| `make smoke` | The same plus the vacuity checks; this is the one to run before a push | 40 to 60 minutes |
| `make prove-relay-reports` | Checks the C contracts and runtime guards for relay reports with smoke tests | about 20 minutes |
| `make prove WP_FCT=mesh_slot_open,mesh_session_open` | Proves only the named functions, for work in progress | a minute or two |
| `make symbolic` | Checks all 12 Tamarin models (`handshake`, `path`, `relay`, `handover`, `lifecycle`, `enroll`, `introduction`, `stream`, `observations`, `federation`, `trunk`, `neighbor`). Defaults to a 16 GB heap limit | Depends on proof search, especially the three-relay witness |

The run succeeds only if it ends with `Proved goals: N / N` and exit status
0. Settings, all overridable on the command line:

- `WP_PAR` (default 6): provers run in parallel. Raise it on an idle machine.
- `WP_TIMEOUT` (default 60): seconds per obligation. On a loaded machine an
  obligation can time out that passes otherwise; rerun with a larger value
  before changing code.
- `WP_PROVERS` defaults to `alt-ergo,z3,cvc5,tip`. TIP applies Gremlin’s
  induction strategies for the encoded sizes of repeated fields.
- `TAMARIN_RTS` (default `-N8 -M16G`): threads and memory limit for Tamarin.

Temporary files go to `build/tmp`, not `/tmp`. `make clean` removes `build/`,
including the AWS-LC build.

## Limits of that evidence

- CI runs the introduction, enrollment, handshake, neighbor, trunk and handover models.
  The other symbolic models and Frama-C proofs run separately.
- The two kinds of proof are not connected. WP covers the C code against its
  contracts, which for the handshake are memory safety and the state it ends
  in; Tamarin covers an idealised protocol. That the C handshake follows the
  modelled protocol rests on review and the tests. Tamarin's cryptography is ideal and says nothing about
  ML-KEM or ML-DSA.
- The backend is trusted, not proved. The proofs assume it writes only what
  `crypto.h` states; whether it computes the right function rests on the
  library and the known-answer tests.
- Record AEAD (`mesh_crypto_aead_seal` / `mesh_crypto_aead_open`) runs on a
  stack `EVP_AEAD_CTX` with zero heap allocations; handshake signing and KEM
  primitives allocate per call and rebuild the ML-DSA key from the seed for
  each signature.
- Handshake objects are large (about 20 KiB each). The caller must call
  `mesh_initiator_wipe` or `mesh_responder_wipe` when an attempt ends;
  nothing is wiped automatically.
- Proofs use WP's typed memory model and hold for callers that meet the
  stated preconditions, including the separation of buffers.
- The replay window keeps one 8-byte slot per position (8 KiB per receive
  key) instead of a 128-byte bitmap. It was chosen because its correctness
  reduces to arithmetic the provers can discharge.
- An unauthenticated or stale M1 does not cancel a responder's pending
  attempt or disturb an M3 reassembly in progress. With `mesh_link_receive`
  alone, one link still has one reassembly buffer, so a sender with a cookie
  can hold it with a made-up M1 commitment for up to three seconds.
  `mesh_hub_receive` moves M1 reassembly into a shared pool capped at
  `per_path` entries per route; a sender that rotates source ports from one
  address gets distinct `path` encodings and can still fill the pool for up
  to three seconds per slot at the cost of cookies and the work budget.
- `node.failures` is a node-wide horizon on failed AEAD verifications across
  every link sharing the `mesh_node`, not a refilling bucket. Two peers that
  share an identical canonical `path` must not collide on `na` during
  concurrent handshakes.
- With one datagram in five lost, a single attempt often fails and the
  caller's next `mesh_link_connect` succeeds: a flight is sent four times at
  most, and side B resends only when it receives a whole duplicate flight.
- A link is about 73 KiB. Records are accepted from any route, while outgoing
  traffic stays on the validated `active_path` until a `PATH_CHALLENGE` to a
  new route gets its matching `PATH_RESPONSE` on that route (at most one live
  probe of four sends over three seconds at a time; an on-path wormhole that
  relays both directions can validate itself as a working route).
- `mesh_link_send` accepts 1 to 1,043 bytes of already encoded DATA. Use `mesh_data_encode` for application chunks.
- The proofs for admission and the link cover memory safety and
  well-formedness. That a
  cookie is accepted only for its own path, and that a completed assembly
  equals the committed flight, rest on the tests and on the trusted HMAC and
  hash, not on a proof.
- `mesh_path_encode` checks the encoding, not the address class: rejecting
  unspecified, multicast and mapped addresses is left to the socket adapter.
- No object is thread-safe. The caller serialises access.
- The session rules implemented are the ones listed above. Key-permission
  leases, policy epochs and the durable sequence store are not implemented;
  the caller must reserve handshake sequence numbers durably.
- Application payloads remain opaque to the transport.

## Layout

```
include/mesh/mesh.h   interface and contracts
include/mesh/crypto.h the primitives the library calls
src/                  implementation and loop invariants
tests/                executable tests
tools/mesh-demo.c     multi-peer UDP mesh, relay and port change demo
proofs/               Tamarin models
rust/                 safe Rust crate (`ncmesh`) and C/Rust FFI layout checks
build.rs              Cargo C11 build against workspace aws-lc-sys headers
```

Build output and every tool's temporary files stay under `build/`.
