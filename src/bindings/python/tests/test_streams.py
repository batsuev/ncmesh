import asyncio
import os
import sys
import tempfile
import unittest
from pathlib import Path

from ncmesh import MeshClient, PeerStatus, parse_address


class Streams(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.client = await self.start("client")
        self.host = await self.start("server", allowed_peers=[self.client.mesh_id])
        self.contact = await self.host.private_address()

    async def start(self, name, **options):
        client = await MeshClient.start(self.root / name, listen="127.0.0.1:0", **options)
        self.addAsyncCleanup(client.aclose)
        return client

    async def pair(self, port):
        listener = await self.host.listen(port)
        outgoing = await self.client.open_stream(
            self.contact, port, direct_addrs=[self.host.local_addr], timeout=5,
        )
        incoming = await asyncio.wait_for(listener.accept(), 3)
        self.addCleanup(outgoing.close)
        self.addCleanup(incoming.close)
        self.contact = self.host.address
        self.assertEqual(incoming.peer_id, self.client.mesh_id)
        self.assertEqual(outgoing.peer_id, self.host.mesh_id)
        return outgoing, incoming

    async def test_peer_status(self):
        with self.assertRaises(ValueError):
            await self.client.peer_status("invalid")
        self.assertIsNone(await self.client.peer_status(self.host.mesh_id))
        outgoing, _ = await self.pair(104)
        status = await self.client.peer_status(outgoing.peer_id)
        self.assertIsInstance(status, PeerStatus)
        self.assertTrue(status.connected)
        self.assertEqual(status.mesh_id, self.host.mesh_id)
        self.assertEqual(status.transport, "direct")
        self.assertEqual(status.endpoint, self.host.local_addr)
        reverse = await self.host.peer_status(self.client.mesh_id)
        self.assertNotEqual(status.is_initiator, reverse.is_initiator)
        await self.client.aclose()
        with self.assertRaises(ConnectionError):
            await self.client.peer_status(self.host.mesh_id)

    async def test_duplex_and_multiplex(self):
        async def round_trip(pair, size):
            left, right = pair
            request = os.urandom(size)
            # A request larger than the flow-control window needs an active reader.
            _, _, received, reply = await asyncio.gather(
                left.write_all(request), right.write_all(b"response"),
                right.readexactly(size), left.readexactly(8),
            )
            self.assertEqual(received, request)
            self.assertEqual(reply, b"response")

        first = await self.pair(101)
        second = await self.pair(102)
        await asyncio.wait_for(asyncio.gather(
            round_trip(first, 350_000), round_trip(second, 8192)
        ), 10)

    async def test_close_releases_pending_read_and_signals_eof(self):
        left, right = await self.pair(103)
        await right.write_all(b"abc")
        self.assertEqual(await left.readexactly(3), b"abc")
        pending = asyncio.create_task(right.read(1))
        await asyncio.sleep(0)
        right.close()
        self.assertEqual(await asyncio.wait_for(pending, 2), b"")
        with self.assertRaises(asyncio.IncompleteReadError):
            await asyncio.wait_for(left.readexactly(1), 3)
        with self.assertRaises(ConnectionError):
            await right.write_all(b"x")

    async def test_identity_survives_reopen(self):
        address = self.client.address
        await self.client.aclose()
        await self.client.aclose()
        with self.assertRaises(ConnectionError):
            await self.client.open_stream(self.host.address, 1)
        reopened = await self.start("client")
        self.assertEqual(reopened.address, address)
        self.assertEqual(parse_address(address), reopened.mesh_id)

    async def test_invalid_addresses_and_deadline(self):
        for suffix in ["/", "?relay=example.org:443", "#label", "@127.0.0.1:1234"]:
            with self.assertRaises(ValueError):
                await self.client.open_stream(self.host.address + suffix, 1)
        with self.assertRaises(ValueError):
            await self.client.open_stream(self.host.address, 0)
        with self.assertRaises(ValueError):
            await self.client.open_stream(self.host.address, 1, direct_addrs=[self.host.local_addr])
        with self.assertRaises(TimeoutError):
            await self.client.open_stream(self.contact, 1, timeout=0.1)

    async def test_cancellation_and_clean_process_exit(self):
        left, right = await self.pair(105)
        pending = asyncio.create_task(right.read(1))
        await asyncio.sleep(0)
        pending.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await pending
        await left.write_all(b"ok")
        self.assertEqual(await asyncio.wait_for(right.readexactly(2), 2), b"ok")

        script = (
            "import asyncio, tempfile\n"
            "from ncmesh import MeshClient\n"
            "async def main():\n"
            "    with tempfile.TemporaryDirectory() as d:\n"
            "        async with await MeshClient.start(d, listen='127.0.0.1:0') as c:\n"
            "            await c.private_address()\n"
            "asyncio.run(main())\n"
        )
        for _ in range(5):
            proc = await asyncio.create_subprocess_exec(
                sys.executable, "-c", script,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            _, stderr = await asyncio.wait_for(proc.communicate(), 15)
            self.assertEqual(proc.returncode, 0, stderr.decode(errors="replace"))
