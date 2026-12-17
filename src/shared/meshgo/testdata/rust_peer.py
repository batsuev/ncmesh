"""Run a Rust endpoint through its asyncio binding for Go interoperability tests."""
import asyncio
import sys
import tempfile

from ncmesh import MeshClient


async def run():
    target, mode, relay = sys.argv[1:]
    args = {"listen": "127.0.0.1:0", "allowed_peers": [target]}
    if mode != "direct":
        args["relays"] = [relay]
        args["relay_only"] = mode != "upgrade"
    with tempfile.TemporaryDirectory() as state:
        async with await MeshClient.start(state, **args) as client:
            listener = await client.listen(17)
            print(await client.private_address(), client.local_addr, flush=True)
            async with await listener.accept() as first:
                request = await first.readexactly(65536)
                status = await client.peer_status(first.peer_id)
                if mode == "upgrade":
                    while status.transport != "direct":
                        await asyncio.sleep(0.01)
                        status = await client.peer_status(first.peer_id)
                else:
                    # Only the Go end uses TCP in the mixed UDP/TCP case.
                    assert status.transport == ("direct" if mode == "direct" else "relay-udp")
                if mode in ("direct", "upgrade"):
                    assert status.relay_hops == ()
                else:
                    (relay_id, incoming), = status.relay_hops
                    assert len(relay_id) == 16 and incoming == mode
                await first.write_all(request)
                async with await client.open_stream("ncmesh://" + target, 18) as second:
                    await second.write_all(request[:100])
                    assert await second.readexactly(2) == b"ok"
                    await first.write_all(b"done")
                    assert await first.readexactly(1) == b"!"


asyncio.run(asyncio.wait_for(run(), 25))
