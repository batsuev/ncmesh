# WebRTC relay transport for browsers

`webrtc-relay.mjs` connects a page to a [mesh-relay](../../bin/mesh-relay/README.md#webrtc-for-browsers)
over a data channel. It has no dependencies.

```js
import { connectRelay } from './webrtc-relay.mjs';

const relay = await connectRelay('webrtc://203.0.113.10:47621');
relay.ondatagram = (bytes) => { /* Uint8Array */ };
relay.onclose = () => { /* connect again */ };
relay.send(datagram); // false if it was dropped
```

This is a transport, not a peer. It carries the same datagrams a native client
sends over UDP, from 5 to 1,200 bytes, which may be lost or reordered. The
page still has to speak the [relay protocol](../../../protobufs/mesh/relay.proto)
and the session protocol inside it. No browser build of the mesh core exists yet.

**Always run a mesh session inside the channel.** All relays share one
certificate with a public private key, because browsers require one. Someone on
the network can pose as the relay, as they can over UDP. They can see which
peers connect and drop traffic. The mesh session authenticates the peer and
protects the content. Plain data sent over this channel is not protected.

## Tests

```sh
cargo build --locked -p mesh-relay
node --test src/bindings/browser/test.mjs
```

The test runs two clients in headless Chrome or Firefox and passes datagrams
between them through a real relay. Set `MESH_BROWSER` to choose the binary.
Without a browser it checks only URL and SDP handling, unless
`MESH_BROWSER_REQUIRED` is set. With Firefox the relay listens on this
machine's network address during the test, because Firefox does not use loopback.
