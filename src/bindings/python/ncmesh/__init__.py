"""Encrypted, multiplexed byte streams for asyncio."""

from __future__ import annotations

import asyncio
import os
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Literal

from . import _native
from ._native import (
    CLOSE_REASON_SESSION_REPLACED,
    DEFAULT_WAITING_AUTH_RETRY_MS,
    PORT_NORMFS,
    PORT_WEB,
    parse_address,
)

__all__ = [
    "CLOSE_REASON_SESSION_REPLACED",
    "DEFAULT_WAITING_AUTH_RETRY_MS",
    "MeshClient",
    "MeshListener",
    "MeshStream",
    "PeerStatus",
    "PORT_NORMFS",
    "PORT_WEB",
    "WAITING_AUTH",
    "WaitingAuth",
    "parse_address",
]


@dataclass(frozen=True, slots=True)
class WaitingAuth:
    """Return from `allow_peer(mesh_id)` to defer admission (`WAITING_AUTH`).

    `next_request_at_ms` is the optional Unix epoch millisecond timestamp of the
    next request. When `None`, the default retry interval (`2_000 ms`) is used.
    """

    next_request_at_ms: int | None = None


WAITING_AUTH = WaitingAuth()


@dataclass(frozen=True, slots=True)
class PeerStatus:
    """Snapshot of the active peer or relay endpoint. No new connection is made."""

    mesh_id: str
    connected: bool
    is_initiator: bool
    floor: int
    transport: Literal["direct", "relay-udp", "relay-tcp"] | None
    endpoint: str | None
    # (short relay ID, incoming transport) in peer-to-local order.
    relay_hops: tuple[tuple[str, Literal["udp", "tcp", "webrtc", "unknown"]], ...] = ()
    rtt_ms: int | None = None
    loss_bp: int | None = None
    state: Literal["connected", "waiting_auth", "disconnected"] = "disconnected"
    next_auth_request_ms: int | None = None


class MeshStream:
    """One full-duplex stream. Reads and writes may progress concurrently."""

    def __init__(self, stream):
        self._stream = stream
        self.peer_id: str = stream.peer_id

    async def read(self, size: int = 65536) -> bytes:
        """Read up to size bytes. An empty result indicates EOF for positive sizes."""
        if size < 0:
            raise ValueError("size must be nonnegative")
        if self._stream is None:
            return b""
        return await self._stream.read(size)

    async def readexactly(self, size: int) -> bytes:
        """Read size bytes or raise asyncio.IncompleteReadError with the partial data."""
        if size < 0:
            raise ValueError("size must be nonnegative")
        data = bytearray()
        while len(data) < size:
            chunk = await self.read(size - len(data))
            if not chunk:
                raise asyncio.IncompleteReadError(bytes(data), size)
            data.extend(chunk)
        return bytes(data)

    async def write_all(self, data: bytes) -> None:
        """Queue all bytes with backpressure. Close on cancellation to avoid partial frames."""
        if self._stream is None:
            raise ConnectionError("Mesh stream closed")
        try:
            await self._stream.write_all(data)
        except asyncio.CancelledError:
            self.close()
            raise

    def close(self) -> None:
        self._stream = None

    async def __aenter__(self) -> MeshStream:
        return self

    async def __aexit__(self, *exc) -> None:
        self.close()


class MeshListener:
    """Accept inbound streams from the client's explicitly allowed peers."""

    def __init__(self, listener):
        self._listener = listener

    async def accept(self) -> MeshStream:
        return MeshStream(await self._listener.accept())


class MeshClient:
    """An ncmesh endpoint with one durable identity and one UDP socket."""

    def __init__(self, endpoint):
        self._endpoint = endpoint
        self.mesh_id: str = endpoint.mesh_id
        self.local_addr: str = endpoint.local_addr
        self.address = "ncmesh://" + self.mesh_id
        self._shutdown = None

    @classmethod
    async def start(
        cls,
        state_dir: str | os.PathLike[str],
        *,
        listen: str = "[::]:0",
        relays: Sequence[str] = (),
        tcp_relays: Sequence[str] = (),
        relay_only: bool = False,
        allowed_peers: Sequence[str] = (),
        allow_peer: Callable[[str], bool | WaitingAuth] | None = None,
        community_relays: bool = False,
    ) -> MeshClient:
        """Open an identity directory. By default no relays or inbound peers are configured."""
        return cls(await _native.start(
            state_dir,
            listen,
            relays,
            tcp_relays,
            relay_only,
            allowed_peers,
            allow_peer,
            community_relays,
        ))

    async def private_address(self) -> str:
        """Return the permanent private address. Anyone who has it can pair at any time."""
        if self._shutdown is not None:
            raise ConnectionError("Mesh client closed")
        return await self._endpoint.private_address()

    async def peer_status(self, mesh_id: str) -> PeerStatus | None:
        """Return the last known route, or None if this peer is unknown."""
        if self._shutdown is not None:
            raise ConnectionError("Mesh client closed")
        status = await self._endpoint.peer_status(mesh_id)
        if status is None:
            return None
        *peer, hops, rtt, loss, state, next_auth_request_ms = status
        return PeerStatus(*peer, tuple(hops), rtt, loss, state, next_auth_request_ms)

    async def open_stream(
        self,
        address: str,
        port: int,
        *,
        direct_addrs: Sequence[str] = (),
        timeout: float = 20.0,
    ) -> MeshStream:
        """Pair with a private contact or reconnect to a saved peer by ID."""
        if self._shutdown is not None:
            raise ConnectionError("Mesh client closed")
        return MeshStream(await self._endpoint.connect(address, port, direct_addrs, timeout))

    def set_allow_peer(self, allow_peer: Callable[[str], bool | WaitingAuth] | None) -> None:
        """Install, replace, or clear (None) the tri-state peer connect hook."""
        if self._shutdown is not None:
            raise ConnectionError("Mesh client closed")
        self._endpoint.set_allow_peer(allow_peer)

    async def notify_auth_updated(self, mesh_id: str) -> None:
        """Wake a peer out of `WAITING_AUTH` immediately after external auth resolves."""
        if self._shutdown is not None:
            raise ConnectionError("Mesh client closed")
        await self._endpoint.notify_auth_updated(mesh_id)

    async def disconnect_peer(self, mesh_id: str, reason: int = 0) -> None:
        """Break all sessions, pending handshakes, enrollments, and streams with mesh_id."""
        if self._shutdown is not None:
            raise ConnectionError("Mesh client closed")
        if not isinstance(reason, int) or isinstance(reason, bool) or not (0 <= reason <= 255):
            raise ValueError("reason must be an integer in 0..=255")
        await self._endpoint.disconnect_peer(mesh_id, reason)

    async def listen(self, port: int) -> MeshListener:
        """Bind a virtual port until the endpoint shuts down."""
        if self._shutdown is not None:
            raise ConnectionError("Mesh client closed")
        return MeshListener(await self._endpoint.listen(port))

    async def aclose(self) -> None:
        """Stop all streams and release the identity directory for reuse."""
        if self._shutdown is None:
            self._shutdown = self._endpoint.shutdown()
        await asyncio.shield(self._shutdown)

    async def __aenter__(self) -> MeshClient:
        return self

    async def __aexit__(self, *exc) -> None:
        await self.aclose()
