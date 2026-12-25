"""Compression of replies (section 7.1): one zstd frame, when that brings a reply to the reader sooner."""

from __future__ import annotations

import math
import sys
import time

from .errors import VerificationError

if sys.version_info >= (3, 14):
    from compression import zstd

    def _compress(data: bytes, level: int) -> bytes:
        return zstd.compress(data, level)

    def _stated_size(frame: bytes) -> int | None:
        return zstd.get_frame_info(frame).decompressed_size

    def _decompress(frame: bytes, size: int) -> bytes:
        decoder = zstd.ZstdDecompressor()
        data = decoder.decompress(frame, max_length=size + 1)
        if not decoder.eof or decoder.unused_data:
            raise zstd.ZstdError("not one whole frame")
        return data

else:
    import zstandard as zstd

    def _compress(data: bytes, level: int) -> bytes:
        return zstd.ZstdCompressor(level).compress(data)

    def _stated_size(frame: bytes) -> int | None:
        size = zstd.frame_content_size(frame)
        return size if size >= 0 else None

    def _decompress(frame: bytes, size: int) -> bytes:
        # Allocates what the frame states, so the caller has to check that first.
        return zstd.ZstdDecompressor().decompress(frame, max_output_size=size, allow_extra_data=False)


NONE, ZSTD = 0, 1
ACCEPTED = 1 << (ZSTD - 1)  # codec n is bit n - 1
_LEAST = 1024  # shorter replies fit into one packet either way
_MEASURED = 64 << 10  # smaller payloads say more about distance than about pace
_LEVELS = ((3, 1.0, 1.0), (1, 0.65, 0.96))  # a level, the time it takes and what it saves, relative to the first
_HOPE = 0.5  # what unknown contents may save
_RETRY = 16  # look again after this many replies went out as they were
_WORTH = 1 / 64


def unpack(frame: bytes, most: int) -> bytes:
    """Read the frame of a peer. Its contents still have to be verified."""
    try:
        size = _stated_size(frame)
        if size and size <= most:  # nobody compresses an empty reply
            return _decompress(frame, size)
    except zstd.ZstdError as e:
        raise VerificationError("a peer sent a damaged compressed reply") from e
    raise VerificationError("a peer sent a compressed reply of an invalid or unknown size")


class Taker:
    """The reader's side of a connection: how much time a byte less would save it."""

    def __init__(self) -> None:
        """Nothing is known yet."""
        self._wire: float | None = None  # seconds per byte
        self._unpack = 1 / 500e6

    def received(self, size: int, took: float) -> None:
        """Learn from bytes that arrived."""
        if size >= _MEASURED:
            seen = took / size
            self._wire = seen if self._wire is None else self._wire + 0.3 * (seen - self._wire)

    def unpack(self, frame: bytes, most: int) -> bytes:
        """Read the frame of a peer, and learn how long that takes."""
        begun = time.perf_counter()
        data = unpack(frame, most)
        if len(data) >= _MEASURED:
            self._unpack += 0.3 * ((time.perf_counter() - begun) / len(data) - self._unpack)
        return data

    @property
    def pace(self) -> int:
        """What to name in a request, in eighths of doublings of 1,000 bytes a second. Zero is unknown."""
        if self._wire is None:
            return 0
        worth = max(self._wire - self._unpack / _HOPE, 1e-15)
        return min(255, max(1, round(8 * math.log2(1e-3 / worth))))


class Chooser:
    """The sender's side of a connection. It learns how fast it compresses and how much the file at hand gains."""

    def __init__(self) -> None:
        """Start with a guess."""
        self._cost = 1 / 120e6  # seconds per byte
        self._saving = _HOPE
        self._of = b""
        self._skipped = 0

    def _choose(self, pace: int) -> tuple[int, float, float] | None:
        wire = 1e-3 / 2 ** (pace / 8) if pace else 1e-6  # lines are slow until known
        for saving in (self._saving, _HOPE if self._skipped >= _RETRY else 0):
            gain, level = max((saving * level[2] * wire - self._cost * level[1], level) for level in _LEVELS)
            if gain > 0:
                return level
        return None

    def pack(self, of: bytes, reply: bytes, pace: int) -> tuple[int, bytes]:
        """Compress a part of the file `of` if it pays for a reader of this pace. Returns the codec and the payload."""
        if len(reply) < _LEAST:
            return NONE, reply
        if of != self._of:
            self._of, self._saving = of, max(self._saving, _HOPE)
        level = self._choose(pace)
        if level is None:
            self._skipped += 1
            return NONE, reply
        self._skipped = 0
        number, relative, saves = level
        begun = time.perf_counter()
        packed = _compress(reply, number)
        if len(reply) >= _MEASURED:
            self._cost += 0.3 * ((time.perf_counter() - begun) / len(reply) / relative - self._cost)
        saving = max(0.0, 1 - len(packed) / len(reply))
        self._saving = (self._saving + saving / saves) / 2
        return (ZSTD, packed) if saving > _WORTH else (NONE, reply)
