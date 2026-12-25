"""Encrypted connections between peers: frames, identity proofs and private sessions (section 6)."""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

from . import _compression, _hash
from ._noise import KEY, TAG, Handshake
from .errors import AccessError, NetworkError, VerificationError
from .keys import SigningKey, verify_signature

if TYPE_CHECKING:
    import socket

    from .access import SecretKey

HELLO = b"NOVAID03"
HEADER = 48
PROOF = 8 + 32 + 64
RPC = (1 << 64) - 1
BLOCK_FRAGMENT = RPC - 1
PRIVATE = RPC - 2
TICKET = RPC - 3
BATCH = RPC - 4
MAX_FRAME = 65535
_OPENING = KEY + 1 + TAG
_ANSWER = KEY + TAG
_SLOWEST = 8 * 1024  # bytes per second, below which a peer counts as stalled
_SERVER, _READER = b"nova server v2", b"nova reader v2"


@dataclass(frozen=True, slots=True)
class Identity:
    """The key and session number that this side proves to its peers."""

    key: SigningKey
    session: int

    @classmethod
    def temporary(cls) -> Identity:
        """An identity for one connection of a client that is not on the network itself."""
        return cls(SigningKey.generate(), 0)

    def proof(self, role: bytes, handshake: bytes) -> bytes:
        """Sign the handshake of a session."""
        header = self.session.to_bytes(8, "big") + bytes.fromhex(self.key.public_key)
        return header + self.key.sign(role + handshake + header)


def _check_proof(role: bytes, handshake: bytes, proof: bytes) -> tuple[int, str]:
    header, public = proof[:40], proof[8:40]
    if not verify_signature(public, role + handshake + header, proof[40:]):
        raise VerificationError("a peer could not prove its identity")
    return int.from_bytes(proof[:8], "big"), _hash.digest(public).hex()


class Channel:
    """A byte stream that is encrypted and authenticated in both directions."""

    def __init__(self, sock: socket.socket, timeout: float) -> None:
        """Take over a connected socket."""
        self._socket = sock
        self._timeout = timeout
        self._inbox = bytearray()
        self.handshake = b""
        self.peer_id = ""
        self.session = 0
        self.taker: _compression.Taker | None = None  # accepts compressed replies if there is one

    def close(self) -> None:
        """End the connection."""
        self._socket.close()

    # Raw bytes

    def _read_raw(self, length: int, deadline: float) -> bytes:
        out = bytearray()
        while len(out) < length:
            left = deadline - time.monotonic()
            if left <= 0:
                raise NetworkError("a peer did not answer in time")
            self._socket.settimeout(min(left, self._timeout))
            try:
                part = self._socket.recv(length - len(out))
            except OSError as e:
                raise NetworkError(f"the connection to a peer failed: {e}") from e
            if not part:
                raise NetworkError("a peer closed the connection")
            out += part
        return bytes(out)

    def _write_raw(self, data: bytes) -> None:
        # The time limit of sendall covers all of the data.
        self._socket.settimeout(self._timeout + len(data) / _SLOWEST)
        try:
            self._socket.sendall(data)
        except OSError as e:
            raise NetworkError(f"the connection to a peer failed: {e}") from e

    def _deadline(self, length: int) -> float:
        return time.monotonic() + self._timeout + length / _SLOWEST

    # Frames

    def send(self, *parts: bytes) -> None:
        """Send bytes. Each part begins a frame of its own."""
        out = bytearray()
        step = MAX_FRAME - TAG
        for data in parts:
            for at in range(0, len(data), step):
                sealed = self._out.encrypt(data[at : at + step])
                out += len(sealed).to_bytes(2, "big") + sealed
        self._write_raw(bytes(out))

    def receive(self, length: int, *, idle: float | None = None) -> bytes:
        """Receive exactly this many bytes. `idle` allows a longer wait for the first one."""
        if idle is not None and not self._inbox:
            self._fill(time.monotonic() + idle, idle)
        deadline = self._deadline(length)
        while len(self._inbox) < length:
            self._fill(deadline)
        data = bytes(self._inbox[:length])
        del self._inbox[:length]
        return data

    def _fill(self, deadline: float, idle: float | None = None) -> None:
        usual = self._timeout
        self._timeout = idle or usual
        try:
            length = int.from_bytes(self._read_raw(2, deadline), "big")
        finally:
            self._timeout = usual
        if length <= TAG:
            raise NetworkError("a peer sent an invalid frame")
        self._inbox += self._in.decrypt(self._read_raw(length, max(deadline, self._deadline(length))))

    def _start(self, noise: Handshake, *, initiator: bool) -> None:
        self._out, self._in = noise.split(initiator=initiator)
        self.handshake = noise.hash
        self._inbox.clear()

    # The side that connects

    @classmethod
    def connect(cls, sock: socket.socket, timeout: float, identity: Identity) -> Channel:
        """Set up a session as the client."""
        channel = cls(sock, timeout)
        noise = Handshake(HELLO)
        channel._write_raw(HELLO + noise.write())
        noise.read(channel._read_raw(_ANSWER, channel._deadline(0)))
        channel._start(noise, initiator=True)
        proof = channel.receive(PROOF)
        channel.session, channel.peer_id = _check_proof(_SERVER, channel.handshake, proof)
        channel.send(identity.proof(_READER, channel.handshake))
        return channel

    def join(self, key: SecretKey, *, public: bool = False) -> None:
        """Enter the private session of a peering key. Has to be the first request."""
        mine = secrets.token_bytes(32)
        self.send(mine + PRIVATE.to_bytes(8, "big") + b"\0" * 8)
        prologue = _prologue(self.handshake, mine, self.receive(32))
        noise = Handshake(prologue, key.raw)
        self.send(_hint(key, prologue) + noise.write(bytes((public,))))
        try:
            answer = self.receive(_ANSWER)
        except NetworkError as e:
            raise AccessError("this peer does not have the peering key") from e
        noise.read(answer)
        self._start(noise, initiator=True)

    def request(self, key: bytes, start: int, length: int, most: int, body: bytes = b"") -> bytes:
        """Send a request and return the reply. An empty reply means that the peer cannot help."""
        accepted = bytes((_compression.ACCEPTED, self.taker.pace)) if self.taker else bytes(2)
        self.send(key + start.to_bytes(8, "big") + accepted + length.to_bytes(6, "big") + body)
        codec, *rest = self.receive(4)
        size = int.from_bytes(rest, "big")
        if size > most:
            raise NetworkError("a peer sent a reply that is too long")
        if codec != _compression.NONE and (codec != _compression.ZSTD or not self.taker):
            raise VerificationError("a peer sent a reply in a format that was not accepted")
        missing, begun = size - len(self._inbox), time.perf_counter()
        payload = self.receive(size)
        if self.taker:
            self.taker.received(missing, time.perf_counter() - begun)
            if codec:
                return self.taker.unpack(payload, most)
        return payload

    def reply(self, codec: int, payload: bytes) -> None:
        """Answer a request. The client measures its pace from the end of the first frame."""
        self.send(bytes((codec,)) + len(payload).to_bytes(3, "big"), payload)

    # The side that serves

    @classmethod
    def accept(cls, sock: socket.socket, timeout: float, identity: Identity) -> Channel:
        """Set up a session as the server."""
        channel = cls(sock, timeout)
        opening = channel._read_raw(len(HELLO) + KEY, channel._deadline(0))
        if not opening.startswith(HELLO):
            raise NetworkError("this connection does not speak Nova")
        noise = Handshake(HELLO)
        noise.read(opening[len(HELLO) :])
        channel._write_raw(noise.write())
        channel._start(noise, initiator=False)
        channel.send(identity.proof(_SERVER, channel.handshake))
        channel.session, channel.peer_id = _check_proof(_READER, channel.handshake, channel.receive(PROOF))
        return channel

    def admit(self, theirs: bytes, keys: list[SecretKey]) -> tuple[SecretKey, bool]:
        """Answer the request for a private session. Returns the key, and whether it is for public data."""
        # Reply before looking for the key, so that nobody learns which ones this side has.
        mine = secrets.token_bytes(32)
        self.send(mine)
        opening = self.receive(32 + _OPENING)
        prologue = _prologue(self.handshake, theirs, mine)
        for key in keys:
            if secrets.compare_digest(_hint(key, prologue), opening[:32]):
                noise = Handshake(prologue, key.raw)
                scope = noise.read(opening[32:])
                if scope not in {b"\0", b"\1"}:
                    break
                self.send(noise.write())
                self._start(noise, initiator=False)
                return key, scope == b"\1"
        raise AccessError("a peer asked for an unknown private session")


def _prologue(handshake: bytes, client: bytes, server: bytes) -> bytes:
    return b"nova private session v2" + handshake + client + server


def _hint(key: SecretKey, prologue: bytes) -> bytes:
    return _hash.keyed(_hash.derive("nova private session hint v2", key.raw), prologue)
