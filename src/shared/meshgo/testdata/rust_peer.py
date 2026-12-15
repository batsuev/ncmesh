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
        args["relay_only"] = True
    with tempfile.TemporaryDirectory() as state:
        async with await MeshClient.start(state, **args) as client:
            listener = await client.listen(17)
            print(client.address, client.local_addr, flush=True)
            async with await listener.accept() as first:
                request = await first.readexactly(65536)
                await first.write_all(request)
                async with await client.open_stream("ncmesh://" + target, 18) as second:
                    await second.write_all(request[:100])
                    assert await second.readexactly(2) == b"ok"
                    await first.write_all(b"done")
                    assert await first.readexactly(1) == b"!"


asyncio.run(asyncio.wait_for(run(), 25))
