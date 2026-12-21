# mesh-relay

Mesh peers use `mesh-relay` for UDP/TCP forwarding and endpoint discovery.
Browsers can reach it over [WebRTC data channels](#webrtc-for-browsers).
Each relay has its own federation signing key. Pass `--state-dir` to keep its
relay ID across restarts. Endpoint session keys stay with the two peers.

Relays establish a trunk independently of peer pairing. The dialing relay
signs the listener ID, the path-bound cookie, its nonce and a temporary
ML-KEM encapsulation key. The listener checks the cookie and signature,
then signs its reply with both IDs, both nonces and the KEM ciphertext.
The listener adds the trunk only when the dialer's first authenticated
frame arrives. While a trunk to that relay is live, a handshake from a
different address or transport is refused. A relay that moves can
reconnect once the old trunk times out, after 18 seconds without traffic
on UDP or 6 seconds on TCP. If both relays dial at once, they keep the
session dialed by the lower relay ID.

Cookie requests keep no state and are answered without a rate limit, because
their source address can be forged. After the cookie proves the address, a
relay verifies up to 24 handshakes per second from strangers and reserves as
many again for configured seeds and current neighbors. Strangers with many
real subnets can still delay another unknown relay. Listing it as a seed
avoids that.

A relay tracks up to 128 relays. One neighbor may fill the spare places. When
the table is full, the neighbor using the most gives way until others hold an
equal share. Direct neighbors always come first.

A relay verifies client return-routability with `HELLO` / `CHALLENGE` cookies,
maintains 30-second circuit bindings capped per client IP (`--per-ip`, 64 by
default), and returns peer circuits in `PEERS` (never disclosing other clients'
IP addresses; each requester only receives its own observed address in
`self_addr` to share with paired peers inside encrypted `ENDPOINT_HINTS`).
Federated relays use signed link-state advertisements and rendezvous lookups to
route opaque datagrams across up to three inter-relay trunks within the
1,200-byte cap.

Each relay authenticates incoming Trunk packets over UDP and TCP.
Trunk packets above 1,120 bytes travel in two authenticated frames. Both
must arrive before forwarding. Data and control use separate keys,
counters and 256-frame replay windows. The originating relay charges
the client circuit for every framed packet. A rejected batch consumes
no sequence numbers. Receiving relays charge
each authenticated frame to the immediate neighbor and the relay-wide
budget, including the MAC and any TCP length prefix. A neighbor shares
eight circuit allowances across its clients. One neighbor can create
up to 2,048 reverse bridges out of 8,192 total.

## How a relay chooses the next hop

For data, the relay computes the lowest total cost for each destination with
one, two or three trunks available. It keeps a table for each remaining hop
budget so a cheap detour cannot strand a packet. Each trunk costs its smoothed
RTT plus 5 ms per percentage point of smoothed probe loss. The relay uses
the higher cost when both ends report a link. Fewer hops break a tie.

For example, one missed probe on a previously clean 10 ms link adds 31 ms.
Two clean 12 ms trunks then win with a combined cost of 24 ms. Successful
probes lower the penalty as the link recovers. Directory lookups and
presence announcements still use minimum-hop routes. Peers separately
[compare end-to-end paths](../../shared/mesh/README.md#path-selection).

## Reading a path report

The first relay records which listener received the sender's packet. A
browser can reach that relay over WebRTC while the receiver uses UDP or
TCP. Later relays forward the client transport and record their own trunk
links. A client cannot supply the first relay's observation.

Reports ride on session readiness and path probes when requested. A relay
running an earlier version can omit the client transport. Treat an unknown
link as missing information. Reports can be inaccurate and grant no access.
See [observing the selected route](../../shared/mesh/README.md#observing-the-selected-route).

## Building

From the repository root:

```bash
cargo build --release -p mesh-relay
```

This produces a single self-contained binary at `target/release/mesh-relay`.

## Running

```bash
# Default: 0.0.0.0:47620, 4096 circuit slots, 8 circuits/IP
./target/release/mesh-relay

# Dual-listener IPv4 + IPv6 + Tier-3 TCP fallback (e.g. UDP/443 + TCP/443)
./target/release/mesh-relay \
  --listen 203.0.113.10:443 \
  --listen [2001:db8::10]:443 \
  --tcp-listen 203.0.113.10:443 \
  --tcp-listen [2001:db8::10]:443 \
  --slots 16384 \
  --per-ip 64 \
  --work-capacity 512 \
  --work-interval-ms 2 \
  --stats-interval-secs 60
```

On Linux a `[::]` listener serves IPv4 and IPv6. Do not add `0.0.0.0` on the same
port, because the second bind fails.

Open UDP (and optional Tier-3 `--tcp-listen` TCP) port `47620` or `443`
inbound/outbound in your server firewall. `mesh-relay` bridges asymmetrically
across UDP and TCP (`TCP <-> mesh-relay <-> UDP`), so a peer on a UDP-blocked
firewall can communicate directly with a peer on UDP/LTE. Every relay
control and forwarded session datagram fits in `<= 1,200` bytes.

Peers reach the relay in the shape of HTTPS: QUIC on UDP and TLS 1.3 on TCP.
Use port `443` for both to match. Each UDP datagram carries 9 more bytes for
the QUIC header, so allow UDP payloads of 1,209 bytes. A path that cannot
carry that still works: once probes show that large datagrams do not arrive,
a packet that does not fit goes as two datagrams of at most 613 bytes. A path
needs an MTU of 641 bytes for IPv4 and 661 for IPv6. Peers and relays from
0.1 send plain packets, which 0.2 drops, so the two do not work together.
Upgrade relays and peers at the same time.

## WebRTC for browsers

`--webrtc-listen` accepts data channels on a UDP port of its own. Each message
is one mesh datagram, and the relay forwards between data channel, UDP and TCP
clients, including clients of federated relays.

```bash
./target/release/mesh-relay --webrtc-listen
```

Give [the browser client](../../bindings/browser/README.md) the address as
`webrtc://203.0.113.10`, with the relay's public IP. Both sides use port 47621
unless you give another, as in `--webrtc-listen 0.0.0.0:443`. There
is no signaling or HTTPS server to run, and pages served over HTTPS can connect.

Browsers require a DTLS certificate and its hash. All relays use
[one certificate](src/webrtc.rs) whose private key is public, so the hash is a
constant in the client. It does not identify a relay. As over UDP, someone on
the network can pose as one, see which peers connect and drop traffic. Mesh
sessions between the peers protect the content.

The client picks the ICE password, so a STUN request does not prove where it
came from. The relay starts at most 64 handshakes per second and sends at most
three bytes per byte received. Once the client echoes an SCTP cookie sent to
its address, that limit is lifted and the channel counts against `--per-ip`.
Forged traffic can still use up the handshake rate and delay new browsers.
Open channels are not affected.

A channel belongs to one client address. After a network change the browser
connects and binds again. The relay accepts up to 1,024 open channels per
listener. It never offers their addresses to federated relays as direct UDP
endpoints, and it rejects relay-to-relay traffic on them. A full-size datagram
takes two UDP packets because of the DTLS and SCTP headers.

## Federation seed names

`--peer-relay pool.example:47620` and `--peer-tcp-relay pool.example:443`
accept pools with multiple IPs. The relay checks DNS every 60 seconds. A
successful answer replaces the seed addresses for that name. Failed or
empty lookups keep the last good set in memory. Literal seeds stay configured.

## Running two federated relays

Start each command in its own terminal on the same machine.

```bash
./target/release/mesh-relay --listen 127.0.0.1:47620 --state-dir ./relay-a
./target/release/mesh-relay --listen 127.0.0.1:47621 --state-dir ./relay-b --peer-relay 127.0.0.1:47620
```

Configure one mesh node with `--relay 127.0.0.1:47620` and its peer with
`--relay 127.0.0.1:47621`. Once connected, endpoints can migrate to a faster
measured path. To exercise the relay chain exclusively, pass `--relay-only`
to both nodes. The relay's periodic stats show `peer_relays` for established
neighbors and `trunk_forwards` for forwarded trunk datagrams.

## Example `systemd` Service

```ini
[Unit]
Description=Mesh Untrusted UDP Relay & Discovery Node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
ExecStart=/usr/local/bin/mesh-relay --listen 0.0.0.0:47620 --slots 16384 --per-ip 64
Restart=always
RestartSec=2
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```
