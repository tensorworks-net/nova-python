"""Getting verified data from several peers."""

from __future__ import annotations

import socket
import threading
from collections import defaultdict
from dataclasses import dataclass
from typing import TYPE_CHECKING, TypeVar

from . import _hash, _tree
from ._channel import RPC, Channel, Identity
from .errors import AccessError, NetworkError, NotFoundError, NovaError, VerificationError

if TYPE_CHECKING:
    from collections.abc import Callable

    from .access import SecretKey
    from .store import Store

_T = TypeVar("_T")
_SPARE = 4


@dataclass(frozen=True, slots=True)
class Peer:
    """Address of a peer.

    Attributes:
        host: Host name or IP address.
        port: TCP port.
        id: Its peer ID, if it is known. A peer that cannot prove this ID is refused.
        session: The session number that it announced, if any.
    """

    host: str
    port: int
    id: str | None = None
    session: int | None = None

    @classmethod
    def parse(cls, text: str) -> Peer:
        """Read `host:port` or `[ipv6]:port`."""
        host, colon, port = text.rpartition(":")
        host = host.removeprefix("[").removesuffix("]")
        if not colon or not host or not port.isdecimal() or not 0 < int(port) < 1 << 16:
            raise ValueError(f"expected host:port, got {text!r}")
        return cls(host, int(port))

    def __str__(self) -> str:
        """The address as `host:port`."""
        return f"[{self.host}]:{self.port}" if ":" in self.host else f"{self.host}:{self.port}"


class Pool:
    """Open connections to peers, for reuse. One pool serves all threads."""

    def __init__(self, identity: Identity | None, timeout: float) -> None:
        """Without an identity each connection gets its own."""
        self._identity = identity
        self.timeout = timeout
        self._idle: dict[tuple[Peer, SecretKey | None], list[Channel]] = defaultdict(list)
        self._lock = threading.Lock()
        self._closed = False

    def close(self) -> None:
        """Close all connections that are not in use."""
        with self._lock:
            self._closed = True
            idle = [channel for channels in self._idle.values() for channel in channels]
            self._idle.clear()
        for channel in idle:
            channel.close()

    def _connect(self, peer: Peer, key: SecretKey | None) -> Channel:
        try:
            sock = socket.create_connection((peer.host, peer.port), self.timeout)
        except OSError as e:
            raise NetworkError(f"cannot connect to {peer}: {e}") from e
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            channel = Channel.connect(sock, self.timeout, self._identity or Identity.temporary())
            if (peer.id or channel.peer_id) != channel.peer_id or (
                peer.session is not None and peer.session != channel.session
            ):
                raise VerificationError(  # noqa: TRY301 - closes the socket below
                    f"{peer} is not the peer that was expected"
                )
            if key:
                channel.join(key)
        except BaseException:
            sock.close()
            raise
        return channel

    def use(self, peer: Peer, key: SecretKey | None, work: Callable[[Channel], _T]) -> _T:
        """Run one request on a connection."""
        with self._lock:
            if self._closed:
                raise NetworkError("this client is closed")
            idle = self._idle[peer, key]
            channel = idle.pop() if idle else None
        if channel:
            try:
                result = work(channel)
            except NetworkError:  # it may have been idle for too long, so try a new one
                channel.close()
            except BaseException:
                channel.close()
                raise
            else:
                self._keep(peer, key, channel)
                return result
        channel = self._connect(peer, key)
        try:
            result = work(channel)
        except BaseException:
            channel.close()
            raise
        self._keep(peer, key, channel)
        return result

    def _keep(self, peer: Peer, key: SecretKey | None, channel: Channel) -> None:
        with self._lock:
            idle = self._idle[peer, key]
            if not self._closed and len(idle) < _SPARE:
                idle.append(channel)
                return
        channel.close()


class Fetcher:
    """Gets objects and ranges of one realm from any peer that has them, and verifies every byte."""

    def __init__(self, pool: Pool, peers: list[Peer], key: SecretKey | None, store: Store | None) -> None:
        """`store` holds what was fetched before, if the caller wants to keep it."""
        self._pool = pool
        self._peers = list(peers)
        self._key = key
        self.store = store
        self._lock = threading.Lock()

    def saving_to(self, store: Store) -> Fetcher:
        """The same peers, but keeping what is fetched in this store."""
        return Fetcher(self._pool, self.peers, self._key, store)

    @property
    def peers(self) -> list[Peer]:
        """The peers, those that delivered lately first."""
        with self._lock:
            return list(self._peers)

    def _rank(self, peer: Peer, *, good: bool) -> None:
        with self._lock:
            if good != (self._peers[0] == peer):
                self._peers.remove(peer)
                self._peers.insert(0 if good else len(self._peers), peer)

    def _first(self, what: str, work: Callable[[Channel], _T | None], turn: int = 0) -> _T:
        peers = self.peers
        failure: NovaError | None = None
        for peer in peers[turn % max(1, len(peers)) :] + peers[: turn % max(1, len(peers))]:
            try:
                found = self._pool.use(peer, self._key, work)
            except (NetworkError, VerificationError, AccessError) as e:
                failure = e
                self._rank(peer, good=False)
                continue
            if found is not None:
                if not turn:
                    self._rank(peer, good=True)
                return found
        if failure:
            raise failure
        raise NotFoundError(f"no peer has {what}" if peers else "there are no peers to ask")

    def object(self, key: bytes) -> bytes:
        """Fetch a whole object of up to 1 MiB."""
        if self.store and (data := self.store.get(key)) is not None and _hash.digest(data) == key:
            return data

        def ask(channel: Channel) -> bytes | None:
            reply = channel.request(key, 0, 0, 8 + _tree.MAX_ENCODED)
            if not reply:
                return None
            size = int.from_bytes(reply[:8], "big")
            if len(reply) < 8 or size > _tree.MAX_WHOLE:  # noqa: PLR2004 - the size
                raise VerificationError("a peer sent an object with an invalid size")
            if size:
                return _tree.decode_range(key, size, 0, size, reply[8:])
            if _hash.digest(b"") != key:
                raise VerificationError("a peer sent data that does not match its hash")
            return b""

        data = self._first(f"the object {key.hex()}", ask)
        if self.store:
            self.store.put(data)
        return data

    def range(self, root: bytes, size: int, start: int, *, turn: int = 0) -> bytes:
        """Fetch the MiB of a file that begins at `start`. `turn` spreads requests over the peers."""
        length = min(_tree.RANGE, size - start)
        if self.store and self.store.size(root) == size:
            return self.store.read_at(root, start, length)

        def ask(channel: Channel) -> bytes | None:
            reply = channel.request(root, start, length, _tree.MAX_ENCODED)
            return _tree.decode_range(root, size, start, length, reply) if reply else None

        return self._first(f"the file {root.hex()}", ask, turn)

    def ask(self, peer: Peer, key: bytes, request: bytes) -> bytes:
        """Call a remote procedure of one peer. The answer is empty if it cannot help."""
        return self._pool.use(peer, self._key, lambda c: c.request(key, RPC, len(request), 16384, request))
