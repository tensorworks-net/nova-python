"""Strict DAG-CBOR as in section 1 of the protocol: every value has exactly one encoding."""

from __future__ import annotations

import math
import struct
from typing import Any

from .errors import ProtocolError

MAX_DEPTH = 32
MAX_OBJECT = 65536
_MIN_INT = -(1 << 63)
_MAX_INT = (1 << 64) - 1


def key_order(key: str) -> tuple[int, bytes]:
    """Sort key of a map key: encoded length first, then bytes."""
    raw = key.encode()
    return len(raw), raw


def _head(major: int, n: int) -> bytes:
    if n < 24:  # noqa: PLR2004 - fits in the first byte
        return bytes((major << 5 | n,))
    if n < 1 << 8:
        return bytes((major << 5 | 24, n))
    if n < 1 << 16:
        return struct.pack(">BH", major << 5 | 25, n)
    if n < 1 << 32:
        return struct.pack(">BI", major << 5 | 26, n)
    return struct.pack(">BQ", major << 5 | 27, n)


def encode(value: Any) -> bytes:
    """Encode None, bool, int, float, str, bytes, lists and maps with text keys."""
    out = bytearray()
    try:
        _encode(value, out, 0)
    except UnicodeEncodeError as e:
        raise ProtocolError("text is not valid Unicode") from e
    return bytes(out)


def _encode(value: Any, out: bytearray, depth: int) -> None:  # noqa: C901, PLR0912 - one branch per CBOR type
    if value is None:
        out.append(0xF6)
    elif isinstance(value, bool):
        out.append(0xF5 if value else 0xF4)
    elif isinstance(value, int):
        if not _MIN_INT <= value <= _MAX_INT:
            raise ProtocolError("integer does not fit in 64 bits")
        out += _head(0, value) if value >= 0 else _head(1, -1 - value)
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise ProtocolError("numbers must be finite")
        out += struct.pack(">Bd", 0xFB, value)
    elif isinstance(value, str):
        raw = value.encode()
        out += _head(3, len(raw))
        out += raw
    elif isinstance(value, (bytes, bytearray, memoryview)):
        out += _head(2, len(value))
        out += value
    elif depth >= MAX_DEPTH:
        raise ProtocolError("data is nested too deeply")
    elif isinstance(value, (list, tuple)):
        out += _head(4, len(value))
        for item in value:
            _encode(item, out, depth + 1)
    elif isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            raise ProtocolError("map keys must be text")
        out += _head(5, len(value))
        for key in sorted(value, key=key_order):
            _encode(key, out, depth + 1)
            _encode(value[key], out, depth + 1)
    else:
        raise ProtocolError(f"cannot encode a value of type {type(value).__name__}")


def decode(data: bytes, *, limit: int = MAX_OBJECT) -> Any:
    """Decode one value, rejecting every encoding that `encode` would not produce."""
    if len(data) > limit:
        raise ProtocolError("object is too large")
    value, end = _decode(data, 0, 0)
    if end != len(data):
        raise ProtocolError("unexpected bytes after an object")
    return value


_SIZES = {24: (1, 24), 25: (2, 1 << 8), 26: (4, 1 << 16), 27: (8, 1 << 32)}


def _argument(data: bytes, at: int) -> tuple[int, int, int]:
    """Return the major type, the argument and the next position."""
    if at >= len(data):
        raise ProtocolError("object ends early")
    major, info = data[at] >> 5, data[at] & 31
    at += 1
    if info < 24:  # noqa: PLR2004 - the argument is in the first byte
        return major, info, at
    if info not in _SIZES:
        raise ProtocolError("indefinite lengths are not allowed")
    width, least = _SIZES[info]
    if at + width > len(data):
        raise ProtocolError("object ends early")
    n = int.from_bytes(data[at : at + width], "big")
    if n < least:
        raise ProtocolError("integer is not in its shortest form")
    return major, n, at + width


def _decode(data: bytes, at: int, depth: int) -> tuple[Any, int]:  # noqa: C901, PLR0912 - see _encode
    if at < len(data) and data[at] >> 5 == 7:  # noqa: PLR2004 - simple values and floats
        first = data[at]
        if first == 0xFB:  # noqa: PLR2004
            if at + 9 > len(data):
                raise ProtocolError("object ends early")
            (number,) = struct.unpack_from(">d", data, at + 1)
            if not math.isfinite(number):
                raise ProtocolError("numbers must be finite")
            return number, at + 9
        if first in _SIMPLE:
            return _SIMPLE[first], at + 1
        raise ProtocolError("unsupported CBOR value")
    major, n, at = _argument(data, at)
    if major == 0:
        return n, at
    if major == 1:
        if n >= 1 << 63:
            raise ProtocolError("integer does not fit in 64 bits")
        return -1 - n, at
    if n > len(data) - at:  # also bounds the number of items, which take a byte or more each
        raise ProtocolError("object ends early")
    if major == 2:  # noqa: PLR2004
        return data[at : at + n], at + n
    if major == 3:  # noqa: PLR2004
        return _text(data[at : at + n]), at + n
    if depth >= MAX_DEPTH:
        raise ProtocolError("data is nested too deeply")
    if major == 4:  # noqa: PLR2004
        items = []
        for _ in range(n):
            item, at = _decode(data, at, depth + 1)
            items.append(item)
        return items, at
    if major == 5:  # noqa: PLR2004
        return _map(data, at, depth, n)
    raise ProtocolError("CBOR tags are not allowed")


_SIMPLE = {0xF4: False, 0xF5: True, 0xF6: None}


def _text(raw: bytes) -> str:
    try:
        return raw.decode()
    except UnicodeDecodeError as e:
        raise ProtocolError("text is not valid UTF-8") from e


def _map(data: bytes, at: int, depth: int, n: int) -> tuple[dict[str, Any], int]:
    found: dict[str, Any] = {}
    last: tuple[int, bytes] | None = None
    for _ in range(n):
        major, length, start = _argument(data, at)
        if major != 3:  # noqa: PLR2004
            raise ProtocolError("map keys must be text")
        raw = data[start : start + length]
        if len(raw) != length:
            raise ProtocolError("object ends early")
        order = (length, raw)
        if last is not None and order <= last:
            raise ProtocolError("map keys are repeated or out of order")
        last = order
        found[_text(raw)], at = _decode(data, start + length, depth + 1)
    return found, at
