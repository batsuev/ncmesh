"""Exercise the same message sizes and byte vectors as the C and Rust tests."""
import unittest

from control import AuthWaitStatus, WaitingAuth
from packet import Packet, PacketReader
from relay import EnrollPush, Forward, Hello, SealedPart, Trunk
from session import Channel, Chunk


class WireTests(unittest.TestCase):
    def test_registration_view(self):
        node = bytes(range(48))
        hello = Hello(node=node, nonce=bytes(16), padding=bytes(58))
        raw = Packet(hello=hello).encode()
        self.assertEqual(len(raw), 131)
        self.assertEqual(raw, Packet(version=0, hello=hello).encode())
        self.assertEqual(PacketReader(memoryview(raw)).get_version(), 0)
        decoded = PacketReader(memoryview(raw)).get_hello()
        self.assertEqual(decoded.get_node(), node)
        self.assertIs(decoded.get_node().obj, raw)

    def test_sealed_introduction_trunk(self):
        push = EnrollPush(nonce=bytes(16), sender=bytes(48), generation=bytes(8),
                          cookie=bytes(48), tag=bytes(48),
                          part=SealedPart.SEALED_PART_1, chunk=bytes(848))
        inner = Packet(enroll_push=push).encode()
        self.assertEqual(len(inner), 1035)
        frame = Trunk(ttl=3, source=b"a" * 8, destination=b"b" * 8,
                      source_slot=65534, destination_slot=65535, inner=inner)
        raw = Packet(trunk=frame).encode()
        self.assertEqual(len(raw), 1072)
        view = PacketReader(memoryview(raw)).get_trunk().get_inner()
        self.assertIs(view.obj, raw)
        self.assertEqual(view, inner)
        forward = Forward(ttl=4, circuit=b"c" * 16, inner=view)
        self.assertEqual(len(Packet(forward=forward).encode()), 1061)

    def test_full_trunk(self):
        frame = Trunk(ttl=3, source=b"a" * 8, destination=b"b" * 8,
                      source_slot=65534, destination_slot=65535, inner=bytes(1163))
        self.assertEqual(len(Packet(trunk=frame).encode()), 1200)

    def test_chunk(self):
        chunk = Chunk(channel=Channel.CHANNEL_CHUNK, base=5, total=6, payload=b"packet")
        self.assertEqual(chunk.encode(), bytes.fromhex("080111050000000000000018062a06") + b"packet")

    def test_waiting_auth(self):
        peer = bytes(range(48))
        nonce = bytes(range(16))
        msg = WaitingAuth(
            nonce=nonce,
            peer=peer,
            retry_after_ms=2000,
            next_request_ms=1_800_000_000_000,
            status=AuthWaitStatus.AUTH_WAIT_PENDING,
        )
        raw = Packet(waiting_auth=msg).encode()
        self.assertLess(len(raw), 131)
        decoded = PacketReader(memoryview(raw)).get_waiting_auth()
        self.assertEqual(decoded.get_nonce(), nonce)
        self.assertEqual(decoded.get_peer(), peer)
        self.assertEqual(decoded.get_retry_after_ms(), 2000)
        self.assertEqual(decoded.get_next_request_ms(), 1_800_000_000_000)
        self.assertEqual(decoded.get_status(), AuthWaitStatus.AUTH_WAIT_PENDING)


if __name__ == "__main__":
    unittest.main()
