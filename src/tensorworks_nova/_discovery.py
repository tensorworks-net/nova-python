"""Finding peers with UDP: seeds and the local network (section 5). There is no search on the public internet."""

from __future__ import annotations

import contextlib
import ipaddress
import secrets
import socket
import struct
import time
from dataclasses import dataclass

from ._fetch import Peer
from .errors import NetworkError

MAGIC = "NOVA3"
PORT = 47474
GROUP = "239.255.42.99"
MAX_CONTACTS = 8
_MAX_PACKET = 1024
_AGAIN = 1.1  # a seed answers one address at most once a second
_JOIN_LIFETIME = 2.0

Address = tuple[str, int]


@dataclass(frozen=True, slots=True)
class Message:
    """A parsed datagram."""

    kind: str
    session: int
    fields: tuple[str, ...]


def number(text: str, most: int = (1 << 64) - 1) -> int | None:
    """Read an unsigned decimal number."""
    if not text.isascii() or not text.isdecimal() or len(text) > 20 or int(text) > most:  # noqa: PLR2004
        return None
    return int(text)


def is_hex(text: str, digits: int) -> bool:
    """Whether text is a hexadecimal string of this length."""
    return len(text) == digits and all(c in "0123456789abcdefABCDEF" for c in text)


_COUNTS = {"HELLO": (1, 1), "PING": (1, 2), "PONG": (1, 2), "JOIN": (2, 2), "PEERS": (2, 2 + MAX_CONTACTS)}
_COUNTS |= {"WANT": (3, 3), "HAVE": (3, 3)}


def parse(data: bytes) -> Message | None:
    """Read a datagram, or return None if it is not one of ours."""
    try:
        magic, kind, session, *fields = data.decode("ascii").split()
    except ValueError:
        return None
    least, most = _COUNTS.get(kind, (0, -1))
    if magic != MAGIC or not is_hex(session, 16) or not least <= len(fields) <= most:
        return None
    if kind in {"HELLO", "JOIN", "PEERS"} and not number(fields[0], 65535):
        return None
    if kind in {"WANT", "HAVE"} and not (is_hex(fields[0], 64) and is_hex(fields[2], 64)):
        return None
    decimal = {"PING": 0, "PONG": 0, "JOIN": 1, "PEERS": 1, "WANT": 1, "HAVE": 1}.get(kind)
    if decimal is not None and number(fields[decimal]) is None:
        return None
    if kind in {"PING", "PONG"} and len(fields) > 1 and not is_hex(fields[1], 32):
        return None
    return Message(kind, int(session, 16), tuple(fields))


def write(kind: str, session: int, *fields: object) -> bytes:
    """Make a datagram."""
    return " ".join([MAGIC, kind, f"{session:016x}", *map(str, fields)]).encode()


def seed_address(text: str) -> Address:
    """Resolve the `host:port` of a seed."""
    seed = Peer.parse(text)
    if seed.port == PORT:
        raise ValueError(f"a seed cannot use port {PORT}")
    try:
        return socket.gethostbyname(seed.host), seed.port
    except OSError as e:
        raise NetworkError(f"cannot find the seed {text}: {e}") from e


def _contact(text: str, seed: Address) -> Peer | None:
    address, _, rest = text.partition("/")
    session, _, port = rest.partition("/")
    host = address.rpartition(":")[0]
    try:
        ip, own = ipaddress.IPv4Address(host), ipaddress.IPv4Address(seed[0])
    except ValueError:
        return None
    # A seed elsewhere must not make this device connect to its own services.
    if (ip.is_loopback and not own.is_loopback) or (ip.is_link_local and not own.is_link_local):
        return None
    tcp = number(port, 65535)
    return Peer(host, tcp, session=int(session, 16)) if tcp and is_hex(session, 16) else None


def introduce(seeds: list[str], timeout: float) -> list[Peer]:
    """Ask seeds for peers. Returns the seeds themselves and the contacts that they name."""
    waiting = {seed_address(seed) for seed in seeds}
    found: list[Peer] = []
    if not waiting:
        return found
    session = secrets.randbits(64)
    nonces: dict[tuple[Address, int], float] = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("0.0.0.0", 0))  # noqa: S104 - seeds can be on any network
        port = sock.getsockname()[1]
        end, again = time.monotonic() + timeout, 0.0
        while waiting and (now := time.monotonic()) < end:
            if now >= again:
                again = now + _AGAIN
                for seed in waiting:
                    nonce = secrets.randbits(64)
                    nonces[seed, nonce] = now
                    _send(sock, write("JOIN", session, port, nonce), seed)
            sock.settimeout(max(0.01, min(again, end) - now))
            try:
                data, sender = sock.recvfrom(_MAX_PACKET)
            except OSError:
                continue
            message = parse(data)
            if message is None or sender not in waiting:
                continue
            if message.kind == "PING":
                _send(sock, write("PONG", session, message.fields[0]), sender)
            elif message.kind == "PEERS":
                sent = nonces.get((sender, int(message.fields[1])))
                if sent is not None and time.monotonic() - sent < _JOIN_LIFETIME:
                    waiting.discard(sender)
                    found.append(Peer(sender[0], int(message.fields[0]), session=message.session))
                    found += [p for c in message.fields[2:] if (p := _contact(c, sender))]
    return list(dict.fromkeys(found))


def _send(sock: socket.socket, data: bytes, to: Address) -> None:
    try:
        sock.sendto(data, to)
    except OSError:
        return  # as good as a lost packet


def open_listener() -> socket.socket:
    """Listen for announcements on the local network."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        sock.bind(("0.0.0.0", PORT))  # noqa: S104 - announcements arrive on every interface
        for address in local_addresses():
            membership = struct.pack("4s4s", socket.inet_aton(GROUP), socket.inet_aton(address))
            try:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
            except OSError:
                continue
    except OSError as e:
        sock.close()
        raise NetworkError(f"cannot listen on the local network: {e}") from e
    return sock


def local_addresses() -> list[str]:
    """IPv4 addresses of this device, as far as the standard library can tell."""
    found = {"0.0.0.0"}  # noqa: S104 - lets the system choose an interface
    with contextlib.suppress(OSError):
        found |= {str(info[4][0]) for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock, contextlib.suppress(OSError):
        sock.connect((GROUP, PORT))  # sends nothing, but picks the usual interface
        found.add(sock.getsockname()[0])
    return sorted(a for a in found if not a.startswith("127."))


def announce(sock: socket.socket, data: bytes) -> None:
    """Send to everyone on the local network."""
    for address in local_addresses():
        try:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(address))
            sock.sendto(data, (GROUP, PORT))
        except OSError:
            continue
    _send(sock, data, ("255.255.255.255", PORT))


def listen(timeout: float) -> list[Peer]:
    """Collect the peers that announce themselves on the local network."""
    found: list[Peer] = []
    with open_listener() as sock:
        end = time.monotonic() + timeout
        while (left := end - time.monotonic()) > 0:
            sock.settimeout(left)
            try:
                data, sender = sock.recvfrom(_MAX_PACKET)
            except OSError:
                continue
            message = parse(data)
            if message and message.kind == "HELLO":
                found.append(Peer(sender[0], int(message.fields[0]), session=message.session))
    return list(dict.fromkeys(found))
