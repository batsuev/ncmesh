# Mesh wire format

Start at [Packet](packet.proto). Each UDP datagram contains one named
submessage. TCP sends the same bytes after a minimal unsigned varint length.
The outer field tag identifies the payload. There is no separate ID prefix.
The wire version defaults to zero and is omitted when sending. Readers
reject unsupported versions. Send exactly one nonempty payload field. Reject
unknown, repeated or mixed outer fields. Add optional information inside a
payload using fresh field numbers.

| Exchange | Order |
| --- | --- |
| [Relay discovery](relay.proto) | Hello → Challenge → Bind → Peers |
| [Enrollment](relay.proto) | EnrollProbe → EnrollCookie → EnrollPush × 5 |
| [Session](session.proto) | Probe → Cookie → Fragment flights M1 through M4 → Record |
| [Paths and routing](control.proto) | Hints and PathSample inside encrypted DATA, neighbor authentication and signed routing updates between relays |

The private address is unpadded Base64url of a `PrivateAddress` with
`version = 1` and `content` set to the serialized `ContactKeys` message.
The two keys occupy 1,952 and 1,184 bytes. The encoded address is 4,196
characters before the scheme and optional hints. Keep it off the wire.

The caller encrypts both its keys in one introduction. Five 848-byte
fragments carry the 1,088-byte KEM ciphertext and the 3,152-byte sealed
payload. The target checks the cookie and each fragment tag before
opening the introduction and verifying the caller ID. The session uses
a separate fresh encapsulation. M1 carries no public key.

Known peers can start a session directly. A relay reads its own Forward or
Trunk envelope and forwards the inner Packet unchanged. Generated readers
borrow the original bytes. Preserve the exact bytes covered by signatures,
MACs and associated data. The signed handshake profile fixes field order and
lengths. Cookie exchanges use fixed padding to limit amplification.

Packets are limited to 1,200 bytes before TCP framing. A handshake fragment
carries up to 1,000 bytes. An EnrollPush occupies 1,035 bytes before
relay framing. An application message can span eight 1,024-byte
chunks. A stream segment carries up to 984 application bytes in one chunk.

## Regeneration

Ordinary builds and the simulator use checked-in Gremlin files. Run
`make fmt` to apply the protobuf style in [the formatter config](.clang-format).
Document every message at its declaration. Use named Packet fields and
enums for choices within a payload. Keep field numbers stable.

For C and Rust use [gremlin.c](https://github.com/norma-core/gremlin.c) at the
revision pinned in the root Makefile. For the simulator point GREMLIN_PY_DIR
at the directory containing gremlin.py, codegen and the gremlin package.

```sh
make protobuf GREMLIN_DIR=../gremlin.c
make protobuf-py GREMLIN_PY_DIR=../gremlin_py
make check
```

The generators require CMake, Ninja, Python 3 and rustfmt. The separate
`make prove-protobuf` target uses the C checkout with Frama-C, Why3,
Alt-Ergo and Z3. It runs the upstream reader proof driver on Packet and its
imports, then the writer driver on payloads with generated write contracts.
Gremlin omits writer contracts for some nested messages, including Packet.
