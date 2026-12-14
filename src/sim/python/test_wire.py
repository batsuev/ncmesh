"""Exercise the same message sizes and byte vectors as the C and Rust tests."""
import unittest

from packet import Packet, PacketReader
from relay import EnrollPush, Forward, Hello, KeyPart, Trunk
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

    def test_full_trunk(self):
        push = EnrollPush(nonce=bytes(16), sender=bytes(48), generation=bytes(8),
                          cookie=bytes(48), invite=bytes(48),
                          part=KeyPart.KEY_PART_FIRST, key_chunk=bytes(976))
        inner = Packet(enroll_push=push).encode()
        self.assertEqual(len(inner), 1163)
        frame = Trunk(ttl=3, source=b"a" * 8, destination=b"b" * 8,
                      source_slot=65534, destination_slot=65535, inner=inner)
        raw = Packet(trunk=frame).encode()
        self.assertEqual(len(raw), 1200)
        view = PacketReader(memoryview(raw)).get_trunk().get_inner()
        self.assertIs(view.obj, raw)
        self.assertEqual(view, inner)
        forward = Forward(ttl=4, circuit=b"c" * 16, inner=view)
        self.assertEqual(len(Packet(forward=forward).encode()), 1189)

    def test_chunk(self):
        chunk = Chunk(channel=Channel.CHANNEL_CHUNK, base=5, total=6, payload=b"packet")
        self.assertEqual(chunk.encode(), bytes.fromhex("080111050000000000000018062a06") + b"packet")


if __name__ == "__main__":
    unittest.main()
