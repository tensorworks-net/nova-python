"""Getting verified data from several peers."""

from __future__ import annotations

import socket
import threading
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import partial
from typing import TYPE_CHECKING, TypeVar

from . import _hash, _tree
from ._channel import BATCH, RPC, Channel, Identity
from ._compression import Taker
from .errors import AccessError, NetworkError, NotFoundError, NovaError, VerificationError

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator

    from .access import SecretKey
    from .store import Store

_T = TypeVar("_T")
_SPARE = 4
MAX_BATCH = 512  # objects in one request
_ABSENT = (1 << 32) - 1
_WRITERS = 8  # a store may wait for the disk after each object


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

    def __init__(self, identity: Identity | None, timeout: float, *, compression: bool = True) -> None:
        """Without an identity each connection gets its own."""
        self._identity = identity
        self._compression = compression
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
            channel.taker = Taker() if self._compression else None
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

    def _kept(self, key: bytes) -> bytes | None:
        data = self.store.get(key) if self.store else None
        return data if data is not None and _hash.digest(data) == key else None

    def objects(self, keys: Iterable[bytes]) -> Iterator[bytes]:
        """Fetch small objects together, and give them in order. What no peer has fails when its turn comes."""
        keys = list(keys)
        found = {key: data for key in dict.fromkeys(keys) if (data := self._kept(key)) is not None}
        kept = len(found)
        for peer in self.peers:
            wanted = [key for key in dict.fromkeys(keys) if key not in found]
            if len(wanted) < 2:  # noqa: PLR2004 - one object costs a round trip either way
                break
            try:
                self._pool.use(peer, self._key, partial(_gather, wanted=wanted, found=found))
            except (NetworkError, VerificationError, AccessError):
                self._rank(peer, good=False)
                continue
            if sum(key in found for key in wanted) * 2 >= len(wanted):  # it probably has the next ones too
                self._rank(peer, good=True)
        if self.store and len(found) > kept:
            with ThreadPoolExecutor(_WRITERS, "nova-store") as pool:
                list(pool.map(self.store.put, list(found.values())[kept:]))
        return (found[key] if key in found else self.object(key) for key in keys)

    def object(self, key: bytes) -> bytes:
        """Fetch a whole object of up to 1 MiB."""
        if (data := self._kept(key)) is not None:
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


def _gather(channel: Channel, wanted: list[bytes], found: dict[bytes, bytes]) -> None:
    """Take what a peer has of some objects."""
    left = [key for key in wanted if key not in found]
    while left:
        asked = left[:MAX_BATCH]
        body = b"".join(asked)
        objects = _split(channel.request(bytes(_hash.LEN), BATCH, len(body), _tree.MAX_ENCODED, body), asked)
        if not objects:
            return
        found.update((key, data) for key, data in zip(asked, objects, strict=False) if data is not None)
        left = left[len(objects) :]  # the rest did not fit


def _split(reply: bytes, asked: list[bytes]) -> list[bytes | None]:
    """What a reply says about each object, up to the last one that it has room for."""
    objects: list[bytes | None] = []
    at = 0
    for key in asked:
        if at == len(reply):
            break
        size = int.from_bytes(reply[at : at + 4], "big")
        at += 4
        if size == _ABSENT:
            objects.append(None)
            continue
        data = reply[at : at + size]
        at += size
        if at > len(reply) or _hash.digest(data) != key:
            raise VerificationError("a peer sent an object that does not match its hash")
        objects.append(data)
    if at != len(reply):
        raise VerificationError("a peer sent more objects than it was asked for")
    return objects
