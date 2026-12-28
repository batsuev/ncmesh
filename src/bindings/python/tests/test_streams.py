import asyncio
import os
import sys
import tempfile
import unittest
from pathlib import Path

from ncmesh import (
    ALLOW,
    DENY,
    WAITING_AUTH,
    ConnectDecision,
    MeshClient,
    PeerStatus,
    parse_address,
)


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

    async def test_allow_peer_hook_and_disconnect_peer(self):
        with self.assertRaises(ValueError):
            await self.start("bad-hook", allow_peer="not-callable")

        with self.assertRaises(ValueError):
            ConnectDecision("invalid")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            ConnectDecision("allow", retry_after_ms=500)
        with self.assertRaises(ValueError):
            ConnectDecision.waiting_auth(retry_after_ms=-1)
        with self.assertRaises(ValueError):
            ConnectDecision.waiting_auth(retry_after_ms=True)  # type: ignore[arg-type]

        allowed = set()
        server = await self.start(
            "hook-server",
            allow_peer=lambda pid: ConnectDecision.allow_if(pid in allowed),
        )
        peer = await self.start("hook-peer")
        contact = await server.private_address()

        with self.assertRaises(ValueError):
            server.set_allow_peer(123)
        with self.assertRaises(ValueError):
            await server.disconnect_peer("invalid")
        with self.assertRaises(ValueError):
            await server.disconnect_peer(peer.mesh_id, reason=300)

        # Unknown peer disconnect is idempotent.
        await server.disconnect_peer(peer.mesh_id)

        # Forbidden peer cannot enroll or connect even with the private contact.
        listener = await server.listen(111)
        with self.assertRaises(TimeoutError):
            await peer.open_stream(
                contact, 111, direct_addrs=[server.local_addr], timeout=0.35,
            )
        self.assertIsNone(await server.peer_status(peer.mesh_id))

        # Allow peer dynamically, establish two streams, then ban and disconnect.
        allowed.add(peer.mesh_id)
        listener2 = await server.listen(112)
        s1_out = await peer.open_stream(
            contact, 111, direct_addrs=[server.local_addr], timeout=5,
        )
        s1_in = await asyncio.wait_for(listener.accept(), 3)
        s2_out = await peer.open_stream(
            server.address, 112, direct_addrs=[server.local_addr], timeout=5,
        )
        s2_in = await asyncio.wait_for(listener2.accept(), 3)
        self.addCleanup(s1_out.close)
        self.addCleanup(s1_in.close)
        self.addCleanup(s2_out.close)
        self.addCleanup(s2_in.close)

        await s1_out.write_all(b"ok")
        self.assertEqual(await asyncio.wait_for(s1_in.readexactly(2), 2), b"ok")

        # Ban via hook and break all connections/streams with peer.
        server.set_allow_peer(lambda _pid: DENY)
        await server.disconnect_peer(peer.mesh_id, reason=7)

        status = await server.peer_status(peer.mesh_id)
        self.assertIsNotNone(status)
        self.assertFalse(status.connected)

        for stream in (s1_in, s2_in, s1_out, s2_out):
            with self.assertRaises((ConnectionError, OSError, asyncio.IncompleteReadError)):
                await asyncio.wait_for(stream.readexactly(1), 3)

        # Banned peer cannot reconnect even after previously pairing.
        with self.assertRaises(TimeoutError):
            await peer.open_stream(
                server.address, 111, direct_addrs=[server.local_addr], timeout=0.35,
            )
        status = await server.peer_status(peer.mesh_id)
        self.assertFalse(status.connected)

        # Returning a raw bool is no longer accepted (fails closed to Deny).
        server.set_allow_peer(lambda _pid: True)  # type: ignore[arg-type,return-value]
        with self.assertRaises(TimeoutError):
            await peer.open_stream(
                server.address, 111, direct_addrs=[server.local_addr], timeout=0.35,
            )
        status = await server.peer_status(peer.mesh_id)
        self.assertFalse(status.connected)

    async def test_waiting_auth_hook_and_immediate_wakeup(self):
        approved = False
        server = await self.start(
            "wait_server",
            allow_peer=lambda _pid: ALLOW if approved else WAITING_AUTH,
        )
        peer = await self.start("wait_peer")
        contact = await server.private_address()
        listener = await server.listen(113)

        connect_task = asyncio.create_task(
            peer.open_stream(
                contact, 113, direct_addrs=[server.local_addr], timeout=5,
            )
        )

        # Wait for both sides to enter WAITING_AUTH with a clean next_auth_retry_ms.
        for _ in range(100):
            st_p = await peer.peer_status(server.mesh_id)
            st_s = await server.peer_status(peer.mesh_id)
            if (
                st_p is not None
                and st_p.state == "waiting_auth"
                and st_s is not None
                and st_s.state == "waiting_auth"
            ):
                break
            await asyncio.sleep(0.02)
        self.assertIsNotNone(st_p)
        self.assertEqual(st_p.state, "waiting_auth")
        self.assertIsNotNone(st_p.next_auth_retry_ms)
        self.assertGreater(st_p.next_auth_retry_ms, 0)
        self.assertIsNotNone(st_s)
        self.assertEqual(st_s.state, "waiting_auth")
        self.assertIsNotNone(st_s.next_auth_retry_ms)
        self.assertGreater(st_s.next_auth_retry_ms, 0)

        # Approve and trigger immediate wakeup -> completes well before 2s default fallback.
        approved = True
        await server.notify_auth_updated(peer.mesh_id)

        s_out = await asyncio.wait_for(connect_task, 1.5)
        s_in = await asyncio.wait_for(listener.accept(), 1.5)
        self.addCleanup(s_out.close)
        self.addCleanup(s_in.close)
        await s_out.write_all(b"hi")
        self.assertEqual(await asyncio.wait_for(s_in.readexactly(2), 2), b"hi")

        st_done = await peer.peer_status(server.mesh_id)
        self.assertEqual(st_done.state, "connected")
        self.assertIsNone(st_done.next_auth_retry_ms)
