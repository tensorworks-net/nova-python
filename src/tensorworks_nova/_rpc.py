"""Remote procedures and the values that hide indexes from outsiders (sections 4.1 and 8)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from . import _cbor, _hash
from .errors import ProtocolError
from .version import MAX_SEQUENCE

MAX_REQUEST = 16384
HEAD = _cbor.encode("Head")


def topic(alias: bytes) -> bytes:
    """Names an index in announcements and `Head` requests."""
    return _hash.derive("nova gossip topic v1", alias)


def partition(alias: bytes) -> bytes:
    """Names a version in requests."""
    return _hash.derive("nova partitions v3", alias)


def seal_head(alias: bytes, sequence: int, version: bytes) -> bytes:
    """Hide a version hash from everyone who does not know the index. Doing it twice undoes it."""
    pad = _hash.keyed(_hash.derive("nova gossip head v1", alias), sequence.to_bytes(8, "little"))
    return bytes(a ^ b for a, b in zip(version, pad, strict=True))


def head_reply(alias: bytes, sequence: int, version: bytes) -> bytes:
    """Answer a `Head` request."""
    return _cbor.encode({"seq": sequence, "sealed": seal_head(alias, sequence, version).hex()})


def read_head(reply: bytes, alias: bytes) -> tuple[int, bytes]:
    """Read the answer to a `Head` request. It is only a hint until the version is verified."""
    value = _cbor.decode(reply)
    if isinstance(value, dict) and value.keys() == {"seq", "sealed"}:
        sequence, sealed = value["seq"], value["sealed"]
        raw = _hash.parse(sealed) if isinstance(sealed, str) else None
        if type(sequence) is int and 0 <= sequence <= MAX_SEQUENCE and raw is not None:
            return sequence, seal_head(alias, sequence, raw)
    raise ProtocolError("a peer sent a malformed answer")


@dataclass(frozen=True, slots=True)
class Have:
    """A question for the items of one leaf that a peer holds."""

    prefix: str
    content: bool

    @classmethod
    def decode(cls, data: bytes) -> Have | None:
        """Read a request. None stands for a procedure that this package does not offer."""
        value: Any = _cbor.decode(data)
        if not isinstance(value, dict) or value.keys() != {"Have"}:
            return None
        body = value["Have"]
        if not isinstance(body, dict) or body.keys() != {"nonce", "prefix", "content"}:
            raise ProtocolError("malformed request")
        nonce, prefix, content = body["nonce"], body["prefix"], body["content"]
        if not isinstance(nonce, bytes) or len(nonce) != 16 or not isinstance(content, bool):  # noqa: PLR2004
            raise ProtocolError("malformed request")
        if not isinstance(prefix, str) or len(prefix) > 32 or set(prefix) - set("0123456789abcdef"):  # noqa: PLR2004
            raise ProtocolError("malformed request")
        return cls(prefix, content)


def have_reply(version: bytes, request: bytes, positions: bytes) -> bytes:
    """Answer a `Have` request."""
    return _cbor.encode({"positions": positions, "proof": _hash.keyed(version, request)})
