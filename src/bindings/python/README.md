# ncmesh for Python

Open encrypted asyncio streams over direct UDP or relays. The native extension
uses the Rust ncmesh service, including its DNS refresh and path selection.
Requires Python 3.10+, Rust 1.99+, CMake and a C11 compiler to build from source.

From the repository root, install in a virtual environment with
`python -m pip install ./src/bindings/python`.

```python
import asyncio
from ncmesh import MeshClient, PORT_WEB

async def fetch(address, relay):
    async with await MeshClient.start(
        "./client-state", relays=[relay], tcp_relays=[relay],
    ) as client:
        async with await client.open_stream(address, PORT_WEB) as stream:
            await stream.write_all(
                b"GET / HTTP/1.1\r\nHost: peer\r\nConnection: close\r\n\r\n"
            )
            while chunk := await stream.read():
                print(len(chunk))

# asyncio.run(fetch("ncmesh://<private-contact>", "relay.example.org:443"))
```

Use one private state directory per running client. Reopening it preserves
`client.mesh_id` and `client.address`. Keep its seed and peer records private.
A client can share its connection across multiple virtual ports. For direct
UDP with no relay pass `direct_addrs=["192.0.2.1:47621"]` to `open_stream`.
For first pairing, the host calls `await client.private_address()` and
sends the resulting URI privately to the caller. The URI is permanent and
anyone who has it can pair. Use that URI for
`open_stream`. Once paired, use the public `client.address` to reconnect.
Configure UDP and TCP relays separately. Use `relay_only=True` to suppress direct upgrades.

Inspect the active path with `status = await client.peer_status(stream.peer_id)`.
For a connected peer, `status.transport` is `direct`, `relay-udp` or `relay-tcp`.
`status.endpoint` names the next hop, which is the relay on a relayed path.
When relays report the path, `status.relay_hops[0][1]` is the remote
client's link into the first relay. It can be `webrtc`, `udp`, `tcp` or
`unknown`. Check for an empty tuple before indexing.
The method returns `None` for an unknown peer. Query again after a path change.

For incoming connections, set `allowed_peers=[peer_mesh_id]` or pass a
synchronous `allow_peer=lambda mesh_id: ConnectDecision...` connect hook
returning `ALLOW`, `DENY`, or `WAITING_AUTH` / `ConnectDecision.waiting_auth(retry_after_ms=...)`
at startup (updatable via `client.set_allow_peer(...)`, with immediate wakeup via
`await client.notify_auth_updated(mesh_id)`), then call `listener = await client.listen(port)`
and `stream = await listener.accept()`. An empty `allowed_peers` list with no
`allow_peer` hook denies incoming connections. Call `await client.disconnect_peer(mesh_id)`
to break all active sessions, pending handshakes, and streams for a peer.
Use one reader per stream. After interrupted frame I/O, close the stream and
open a fresh one. The client owns its listeners until `await client.aclose()`.
