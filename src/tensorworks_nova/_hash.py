"""The hash functions of the protocol: BLAKE3 plain, keyed and for key derivation."""

from __future__ import annotations

from blake3 import blake3

from .errors import ProtocolError

LEN = 32


def digest(data: bytes) -> bytes:
    """H(x)."""
    return blake3(data).digest()


def derive(context: str, data: bytes) -> bytes:
    """D(c, x)."""
    return blake3(data, derive_key_context=context).digest()


def keyed(key: bytes, data: bytes) -> bytes:
    """K(k, x)."""
    return blake3(data, key=key).digest()


def parse(text: str) -> bytes | None:
    """Read 64 hexadecimal digits, or return None."""
    if len(text) != 2 * LEN or not text.isascii() or not text.isalnum():
        return None
    try:
        return bytes.fromhex(text)
    except ValueError:
        return None


def expect(value: object, what: str) -> bytes:
    """Require a 32-byte string from a decoded object."""
    if not isinstance(value, bytes) or len(value) != LEN:
        raise ProtocolError(f"{what} is not a 32-byte hash")
    return value
