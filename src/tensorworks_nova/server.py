"""Serving the indexes and files of a store to other peers."""

from __future__ import annotations

import contextlib
import secrets
import socket
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from . import _discovery, _hash
from ._channel import BATCH, BLOCK_FRAGMENT, HEADER, PRIVATE, RPC, TICKET, Channel, Identity
from ._compression import ACCEPTED, NONE, Chooser
from ._library import Library
from ._rpc import MAX_REQUEST
from .errors import NetworkError, NovaError
from .keys import SigningKey

if TYPE_CHECKING:
    from collections.abc import Iterable
    from types import TracebackType

    from .access import SecretKey
    from .store import Store

MAX_CLIENTS = 64
MAX_PER_HOST = 16
_IDLE = 10.0
_SPARE = 1.0  # a connection that is idle for this long gives way to a new one when all are taken


@dataclass(eq=False, slots=True)
class _Client:
    sock: socket.socket
    host: str
    idle_since: float | None = field(default_factory=time.monotonic)


class Server:
    """Serves everything in a store, and introduces peers to each other if it has a UDP port.

    Versions that are published to the store later are served as well.

    Example:
        ```python
        with Server(store, port=41000) as server:
            print(server.port)
            server.wait()
        ```
    """

    def __init__(
        self,
        store: Store,
        *,
        host: str = "0.0.0.0",  # noqa: S104 - a peer is there to be reached
        port: int = 0,
        udp_port: int | None = None,
        lan: bool = False,
        seeds: Iterable[str] = (),
        keys: Iterable[SecretKey] = (),
        identity: SigningKey | None = None,
        timeout: float = 5.0,
        compression: bool = True,
    ) -> None:
        """Set up a server. `start`, or a `with` statement, opens its ports.

        Args:
            store: What to serve. Its public part is available to anyone who can connect.
            host: Address to listen on. By default all IPv4 addresses.
            port: TCP port. 0 picks a free one.
            udp_port: Act as a seed on this UDP port, so that others can find this peer and each other. 0 picks a free
                one. Port 47474 is taken by the local network.
            lan: Announce this peer on the local network.
            seeds: Register with these seeds, as `host:port`.
            keys: Peering keys of the private indexes to serve. Without its key, an index stays hidden.
            identity: The key of this peer. By default a new one, which gives it a new peer ID.
            timeout: Seconds to wait for a slow peer.
            compression: Compress replies for peers that accept it, when that is faster.
        """
        if udp_port == _discovery.PORT:
            raise ValueError(f"UDP port {_discovery.PORT} is reserved for the local network")
        self._address = (host, port)
        self._udp_port = udp_port
        self._lan = lan
        self._seeds = list(seeds)
        self._timeout = timeout
        self._compression = compression
        self._identity = Identity(identity or SigningKey.generate(), secrets.randbits(64))
        self._public = Library(store, None)
        self._private = {key: Library(store, key) for key in keys}
        self._ticket_secret = secrets.token_bytes(32)
        self._clients: set[_Client] = set()
        self._lock = threading.Lock()
        self._stopped = threading.Event()
        self._listener: socket.socket | None = None
        self._beacon: _Beacon | None = None
        self._threads: list[threading.Thread] = []

    @property
    def peer_id(self) -> str:
        """The ID that this peer proves to others."""
        return _hash.digest(bytes.fromhex(self._identity.key.public_key)).hex()

    @property
    def port(self) -> int:
        """The TCP port."""
        if self._listener is None:
            raise RuntimeError("the server is not running")
        return int(self._listener.getsockname()[1])

    @property
    def udp_port(self) -> int | None:
        """The UDP port, if there is one."""
        return self._beacon.port if self._beacon else None

    def start(self) -> None:
        """Open the ports and serve in background threads."""
        if self._listener or self._stopped.is_set():
            raise RuntimeError("a server can be started once")
        family = socket.AF_INET6 if ":" in self._address[0] else socket.AF_INET
        listener = socket.create_server(self._address, family=family, backlog=MAX_CLIENTS)
        listener.settimeout(0.5)  # not every system wakes a waiting thread when the socket is closed
        self._listener = listener
        try:
            if self._udp_port is not None or self._lan or self._seeds:
                self._beacon = _Beacon(self, self._udp_port, self._seeds, lan=self._lan)
        except BaseException:
            listener.close()
            raise
        jobs = [self._accept, self._warm] + (self._beacon.jobs if self._beacon else [])
        self._threads = [threading.Thread(target=job, name="nova-server", daemon=True) for job in jobs]
        for thread in self._threads:
            thread.start()

    def close(self) -> None:
        """Stop serving and close all connections."""
        self._stopped.set()
        if self._listener:
            with contextlib.suppress(OSError):
                self._listener.shutdown(socket.SHUT_RDWR)  # wakes the thread at once on Linux
            self._listener.close()
        with self._lock:
            clients = list(self._clients)
        for client in clients:
            _hang_up(client.sock)
        if self._beacon:
            self._beacon.close()
        for thread in self._threads:
            if thread is not threading.current_thread():
                thread.join(self._timeout)

    def wait(self, timeout: float | None = None) -> bool:
        """Block until the server is closed. Returns false if the time ran out first."""
        return self._stopped.wait(timeout)

    def __enter__(self) -> Server:
        """Start the server."""
        self.start()
        return self

    def __exit__(
        self, kind: type[BaseException] | None, error: BaseException | None, trace: TracebackType | None
    ) -> None:
        """Stop the server."""
        self.close()

    def _libraries(self) -> list[Library]:
        return [self._public, *self._private.values()]

    def _warm(self) -> None:
        while not self._stopped.is_set():
            for library in self._libraries():
                for _ in library.warm():
                    if self._stopped.is_set():
                        return
            self._stopped.wait(60)

    # Connections

    def _accept(self) -> None:
        listener = self._listener
        while listener and not self._stopped.is_set():
            try:
                sock, address = listener.accept()
            except OSError:
                if self._stopped.wait(0.05):
                    return
                continue
            client = _Client(sock, str(address[0]))
            if self._admit(client):
                threading.Thread(target=self._serve, args=(client,), name="nova-peer", daemon=True).start()
            else:
                sock.close()

    def _admit(self, client: _Client) -> bool:
        with self._lock:
            held = Counter(c.host for c in self._clients)
            if self._stopped.is_set():
                return False
            if held[client.host] >= MAX_PER_HOST and not client.host.startswith("127.") and client.host != "::1":
                return False
            if len(self._clients) >= MAX_CLIENTS:
                now = time.monotonic()
                idle = [c for c in self._clients if c.idle_since is not None and now - c.idle_since > _SPARE]
                if not idle:
                    return False
                spare = max(idle, key=lambda c: (held[c.host], -(c.idle_since or now)))
                self._clients.discard(spare)
                _hang_up(spare.sock)
            self._clients.add(client)
            return True

    def _serve(self, client: _Client) -> None:
        try:
            client.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            channel = Channel.accept(client.sock, self._timeout, self._identity)
            library = self._public
            chooser = Chooser()
            first = True
            while not self._stopped.is_set():
                client.idle_since = time.monotonic()
                header = channel.receive(HEADER, idle=_IDLE)
                client.idle_since = None
                key = header[:32]
                start, length = int.from_bytes(header[32:40], "big"), int.from_bytes(header[42:], "big")
                codecs, pace = header[40:42]
                if start == PRIVATE:
                    if not first:
                        return
                    peering, public = channel.admit(key, list(self._private))
                    library = self._public if public else self._private[peering]
                    first = False
                    continue
                first = False
                body = b""
                if start in {RPC, BATCH}:
                    if not 0 < length <= MAX_REQUEST or (start == BATCH and length % _hash.LEN):
                        return
                    body = channel.receive(length)
                codec, reply = NONE, self._reply(library, key, start, length, body)
                if self._compression and codecs & ACCEPTED:
                    codec, reply = chooser.pack(key, reply, pace)
                channel.reply(codec, reply)
        except (NovaError, OSError):
            pass  # this peer is gone or misbehaves, and others are not affected
        finally:
            with self._lock:
                self._clients.discard(client)
            client.sock.close()

    def _reply(self, library: Library, key: bytes, start: int, length: int, body: bytes) -> bytes:
        if start == RPC:
            return library.call(key, body)
        if start == BATCH:
            return library.batch(body)
        if start == BLOCK_FRAGMENT:
            return b""
        if start == TICKET:
            name = secrets.token_bytes(16)
            return name + self._ticket_key(name)
        return library.range(key, start, length) if length else library.whole(key)

    def _ticket_key(self, name: bytes) -> bytes:
        return _hash.keyed(self._ticket_secret, b"nova ping ticket v3" + name)

    def _seal(self, ticket: bytes, challenge: int) -> str:
        """Prove in a PONG that this is the peer that handed out the ticket."""
        message = self._identity.session.to_bytes(8, "big") + challenge.to_bytes(8, "big")
        return _hash.keyed(self._ticket_key(ticket), message)[:16].hex()


def _hang_up(sock: socket.socket) -> None:
    with contextlib.suppress(OSError):
        sock.shutdown(socket.SHUT_RDWR)


_INTERVAL = 2.0
_LIFETIME = 8.0
_MAX_KNOWN = 1024
_MAX_KNOWN_PER_HOST = 64


@dataclass(slots=True)
class _Registration:
    """A peer that asked this seed for others."""

    session: int
    port: int
    nonce: int
    joined: float
    challenge: int = 0
    alive: float = 0.0
    peer_id: str | None = None
    probing: bool = False
    failures: int = 0


class _Beacon:
    """The UDP side of a server: answers pings, introduces peers, and announces this one."""

    def __init__(self, server: Server, port: int | None, seeds: list[str], *, lan: bool) -> None:
        self._server = server
        self._is_seed = port is not None
        self._seeds = [_discovery.seed_address(seed) for seed in seeds]
        self._known: dict[_discovery.Address, _Registration] = {}
        self._lock = threading.Lock()
        self._probes = ThreadPoolExecutor(4, "nova-identify")
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._listener: socket.socket | None = None
        try:
            self._socket.bind((server._address[0] if ":" not in server._address[0] else "0.0.0.0", port or 0))  # noqa: S104, SLF001
            if lan:
                self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                self._listener = _discovery.open_listener()
        except (OSError, NetworkError):
            self._socket.close()
            raise
        self.port = int(self._socket.getsockname()[1])
        self.jobs = [lambda: self._listen(self._socket), self._announce]
        if self._listener:
            listener = self._listener
            self.jobs.append(lambda: self._listen(listener))

    def close(self) -> None:
        self._probes.shutdown(wait=False, cancel_futures=True)
        self._socket.close()
        if self._listener:
            self._listener.close()

    def _send(self, kind: str, to: _discovery.Address, *fields: object) -> None:
        with contextlib.suppress(OSError):
            self._socket.sendto(_discovery.write(kind, self._server._identity.session, *fields), to)  # noqa: SLF001

    def _listen(self, sock: socket.socket) -> None:
        stopped = self._server._stopped  # noqa: SLF001
        with contextlib.suppress(OSError):
            sock.settimeout(0.5)
        while not stopped.is_set():
            try:
                data, sender = sock.recvfrom(1024)
            except OSError:
                continue
            message = _discovery.parse(data)
            if message and message.session != self._server._identity.session:  # noqa: SLF001
                self._handle(message, sender)

    def _handle(self, message: _discovery.Message, sender: _discovery.Address) -> None:
        fields = message.fields
        if message.kind == "PING":
            challenge = int(fields[0])
            seal = [self._server._seal(bytes.fromhex(fields[1]), challenge)] if len(fields) > 1 else []  # noqa: SLF001
            self._send("PONG", sender, challenge, *seal)
        elif message.kind == "WANT":
            for library in self._server._libraries():  # noqa: SLF001
                if newer := library.newer_than(bytes.fromhex(fields[0]), int(fields[1])):
                    self._send("HAVE", sender, fields[0], *newer)
        elif message.kind == "JOIN" and self._is_seed:
            self._join(message, sender)
        elif message.kind == "PONG":
            self._pong(message, sender)

    def _join(self, message: _discovery.Message, sender: _discovery.Address) -> None:
        port, nonce, now = int(message.fields[0]), int(message.fields[1]), time.monotonic()
        with self._lock:
            known = self._known.get(sender)
            if known and (known.session, known.port) == (message.session, port):
                known.nonce, known.joined = nonce, now
                ready = now - known.alive < _LIFETIME
            else:
                per_host = sum(address[0] == sender[0] for address in self._known)
                if len(self._known) >= _MAX_KNOWN or (per_host >= _MAX_KNOWN_PER_HOST and sender[0] != "127.0.0.1"):
                    return
                known = self._known[sender] = _Registration(message.session, port, nonce, now, alive=-_LIFETIME)
                ready = False
        if ready:
            self._introduce(sender)
        else:
            self._ping(sender, known)

    def _ping(self, to: _discovery.Address, known: _Registration) -> None:
        known.challenge = secrets.randbits(64)
        self._send("PING", to, known.challenge)

    def _pong(self, message: _discovery.Message, sender: _discovery.Address) -> None:
        now = time.monotonic()
        with self._lock:
            known = self._known.get(sender)
            if not known or known.session != message.session or int(message.fields[0]) != known.challenge:
                return
            known.alive = now
            probe = known.peer_id is None and not known.probing and known.failures < 3  # noqa: PLR2004
            known.probing = known.probing or probe
            fresh = now - known.joined < _INTERVAL
        if probe:
            with contextlib.suppress(RuntimeError):  # closing
                self._probes.submit(self._probe, sender, known)
        if fresh:
            self._introduce(sender)

    def _probe(self, sender: _discovery.Address, known: _Registration) -> None:
        """Check that a peer really serves at the port that it named."""
        found = None
        with (
            contextlib.suppress(OSError, NovaError),
            socket.create_connection((sender[0], known.port), 1.5) as sock,
        ):
            channel = Channel.connect(sock, 4.0, self._server._identity)  # noqa: SLF001
            found = channel.peer_id if channel.session == known.session else None
        with self._lock:
            known.probing = False
            known.peer_id = found
            known.failures += found is None

    def _introduce(self, to: _discovery.Address) -> None:
        now = time.monotonic()
        with self._lock:
            target = self._known.get(to)
            if target is None:
                return
            others = [
                f"{address[0]}:{address[1]}/{k.session:016x}/{k.port}"
                for address, k in self._known.items()
                if address != to and k.peer_id and now - k.alive < _LIFETIME and now - k.joined < _LIFETIME
            ]
            nonce = target.nonce
        chosen = secrets.SystemRandom().sample(others, min(len(others), _discovery.MAX_CONTACTS))
        self._send("PEERS", to, self._server.port, nonce, *chosen)

    def _announce(self) -> None:
        server = self._server
        while not server._stopped.is_set():  # noqa: SLF001
            for seed in self._seeds:
                self._send("JOIN", seed, server.port, secrets.randbits(64))
            if self._listener:
                hello = _discovery.write("HELLO", server._identity.session, server.port)  # noqa: SLF001
                with contextlib.suppress(OSError):
                    _discovery.announce(self._socket, hello)
            now = time.monotonic()
            with self._lock:
                gone = [a for a, k in self._known.items() if now - max(k.alive, k.joined) > _LIFETIME]
                for address in gone:
                    del self._known[address]
                known = list(self._known.items())
            for address, registration in known:
                self._ping(address, registration)
            server._stopped.wait(_INTERVAL)  # noqa: SLF001
