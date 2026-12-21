# Mesh peer for browsers

A page can be a full mesh peer. It pairs with native peers or other pages,
opens streams in both directions and has the same post-quantum sessions. The
peer is the C core and the Rust service compiled to WebAssembly. All its
traffic goes through a [mesh-relay](../../bin/mesh-relay/README.md#webrtc-for-browsers)
over WebRTC (`webrtc://`) or WebSocket (`wss://`, multiplexed with native cover TCP on port 443).

## Build

```sh
rustup target add wasm32-unknown-unknown
make browser
```

This needs `clang` with the wasm32 target, which Apple's version lacks. Serve
the files in `target/browser` together, or install them as an npm package. The
WebAssembly file is about 270 KB compressed.

```sh
npm pack ./target/browser   # normacore-mesh-browser-0.2.1.tgz
npm install ./normacore-mesh-browser-0.2.1.tgz
```

The package is not on the npm registry. It has types and no dependencies.
Bundlers that follow `new URL(…, import.meta.url)` include the WebAssembly file
themselves, as Vite does. Otherwise pass its URL or bytes as `module`.

## Use

```js
import { MeshPeer } from '@normacore/mesh-browser'; // or './peer.mjs'

const peer = await MeshPeer.open({
  relays: ['webrtc://203.0.113.10', 'wss://mesh.normacore.dev'],
  storage,
});
const id = await peer.connect('ncmesh://…'); // the other side's private address

const stream = await peer.openStream(id, 2);
const writer = stream.writable.getWriter();
writer.write(new TextEncoder().encode('hello'));
await writer.close(); // the peer has it all
for await (const bytes of stream.readable) { /* Uint8Array */ }

for await (const incoming of await peer.listen(7)) { /* incoming.peer */ }
```

[`peer.d.mts`](peer.d.mts) describes the whole API. Both peers must be on the
same relay, or on relays that federate. Relays in an address are ignored, as
those are UDP and TCP relays.

Call `peer.close()` on `pagehide`. If a page goes away without it, the other
side can take 10 seconds to notice, and until then may not accept a new session.

## Relay names

A page cannot query DNS. Chrome resolves names in WebRTC addresses, but Firefox
does not. To use a relay's hostname, pass a `lookup` function that returns all
of its IP addresses:

```js
await MeshPeer.open({
  relays: ['webrtc://mesh.normacore.dev'],
  lookup: async (hostname) => (await fetch(`/api/resolve/${hostname}`)).json(),
});
```

Your server is the best place to resolve it. The peer asks again every minute,
connects to new addresses and leaves the ones that are gone. A failed or empty
answer keeps the last good one. At most eight addresses per name are used.

`wss://` relays (`wss://mesh.normacore.dev` or `wss://mesh.normacore.dev:443/path`)
use the browser's own DNS and TLS directly, so they do not need a `lookup` function
and work behind firewalls that block UDP/WebRTC. When both `webrtc://` and `wss://`
relays are configured, the peer automatically chooses between them using the same rules
as native peers: WebRTC is preferred on first dial (with a 1-second grace window when
WebRTC is reachable, or immediate `wss://` dial when UDP/WebRTC is blocked), paired
RTT/loss sampling migrates to the healthier transport, silent relays fail over within
the session, and stalled `wss://` connections are demoted to standby. On the relay side,
pass `--tls-cert` and `--tls-key` (and optionally `--ws-path`) to
`mesh-relay --tcp-listen 0.0.0.0:443`: native TCP peers keep their cover handshake on
port 443 while browsers upgrade to `wss://`.

## Storage belongs to the app

Without `storage`, each page load is a new peer that has to pair again. To keep
an identity, pass an object with two methods:

```js
const storage = {
  async load() { /* every [name, Uint8Array] stored so far */ },
  async put(name, bytes) { /* resolve once it is safely stored */ },
};
```

- The record `.crypto_seed` is the private identity. Anyone who reads it can act
  as this peer, including any script that runs on the page's origin.
- The other records are paired peers and replay counters. `put` must reject if
  it could not store a record. Never restore an older copy of them.
- Only one peer may use the records at a time. If users can open two tabs, the
  app has to prevent that, for example with the Web Locks API.

## Limits

- Browsers slow the timers of hidden tabs. Transfers there can be slower.

## Only the transport

`@normacore/mesh-browser/relay` is `webrtc-relay.mjs`. It works without the peer. It carries
relay datagrams of 5 to 1,200 bytes, which may be lost or reordered.

```js
import { connectRelay } from '@normacore/mesh-browser/relay';

const relay = await connectRelay('webrtc://203.0.113.10');
relay.ondatagram = (bytes) => { /* Uint8Array */ };
relay.onclose = () => { /* connect again */ };
relay.send(datagram); // false if it was dropped
```

**Always run a mesh session inside the channel.** `MeshPeer` does. All relays
share one certificate with a public private key, because browsers require one.
Someone on the network can pose as the relay, as they can over UDP. They can
see which peers connect and drop traffic. The mesh session authenticates the
peer and protects the content. Plain data sent over this channel is not
protected.

## Tests

`make test-wasm` runs the peer against native peers in Node, then in headless
Chrome or Firefox. `make test-browser` tests only the transport. Set
`MESH_BROWSER` to choose the binary. Without a browser those parts are skipped,
unless `MESH_BROWSER_REQUIRED` is set. With Firefox the relay listens on this
machine's network address during the test, because Firefox does not use loopback.
