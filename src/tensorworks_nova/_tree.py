"""BLAKE3 as a tree: proofs for parts of a file in the Bao format with groups of 16 KiB (section 7).

The `blake3` package has no access to chaining values, so numpy computes them here, many at a time.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

import numpy as np

from . import _hash
from .errors import VerificationError

if TYPE_CHECKING:
    from collections.abc import Callable

    import numpy.typing as npt

    Words = npt.NDArray[np.uint32]

CHUNK = 1024
GROUP_CHUNKS = 16
GROUP = CHUNK * GROUP_CHUNKS
RANGE = 1 << 20
MAX_WHOLE = 1 << 20
MAX_ENCODED = MAX_WHOLE + (64 << 10)
_BLOCK = 64
_PARENT = 64

_IV = np.array(
    [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19], dtype=np.uint32
)
_CHUNK_START, _CHUNK_END, _PARENT_FLAG, _ROOT = 1, 2, 4, 8


def _schedule() -> list[list[int]]:
    permutation = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
    rounds = [list(range(16))]
    for _ in range(6):
        rounds.append([rounds[-1][i] for i in permutation])
    return rounds


# Each round mixes the columns with words 0-7 of the message and the diagonals with words 8-15.
_ROUNDS = [tuple(np.array(r[start::2][:4]) for start in (0, 1, 8, 9)) for r in _schedule()]


def _mix(rows: list[Words], x: Words, y: Words) -> None:
    a, b, c, d = rows
    for word, turn_d, turn_b in ((x, 16, 12), (y, 8, 7)):
        a += b
        a += word
        d ^= a
        d[:] = d >> turn_d | d << (32 - turn_d)
        c += d
        b ^= c
        b[:] = b >> turn_b | b << (32 - turn_b)


def _compress(cv: Words, block: Words, counter: npt.NDArray[np.uint64], length: int, flags: Words) -> Words:
    """Compress one block in each lane. The first axis is the word and the last one the lane."""
    lanes = cv.shape[1]
    d = np.empty((4, lanes), dtype=np.uint32)
    d[0] = counter & np.uint64(0xFFFFFFFF)
    d[1] = counter >> np.uint64(32)
    d[2] = length
    d[3] = flags
    rows = [cv[:4].copy(), cv[4:].copy(), np.repeat(_IV[:4, None], lanes, axis=1), d]
    for columns_x, columns_y, diagonals_x, diagonals_y in _ROUNDS:
        _mix(rows, block[columns_x], block[columns_y])
        rows = [rows[0], np.roll(rows[1], -1, 0), np.roll(rows[2], -2, 0), np.roll(rows[3], -3, 0)]
        _mix(rows, block[diagonals_x], block[diagonals_y])
        rows = [rows[0], np.roll(rows[1], 1, 0), np.roll(rows[2], 2, 0), np.roll(rows[3], 3, 0)]
    return np.concatenate([rows[0] ^ rows[2], rows[1] ^ rows[3]])


def _full_chunks(data: bytes | memoryview, counters: npt.NDArray[np.uint64]) -> Words:
    lanes = len(counters)
    words = np.frombuffer(data, dtype="<u4").astype(np.uint32, copy=False).reshape(lanes, 16, 16)
    blocks = words.transpose(1, 2, 0)
    cv = np.repeat(_IV[:, None], lanes, axis=1)
    for i in range(16):
        flags = np.uint32((_CHUNK_START if i == 0 else 0) | (_CHUNK_END if i == 15 else 0))  # noqa: PLR2004
        cv = _compress(cv, np.ascontiguousarray(blocks[i]), counters, _BLOCK, np.full(lanes, flags))
    return np.transpose(cv)


def _short_chunk(data: bytes, counter: int) -> Words:
    cv = _IV[:, None]
    count = max(1, -(-len(data) // _BLOCK))
    at = np.array([counter], dtype=np.uint64)
    for i in range(count):
        part = data[i * _BLOCK : (i + 1) * _BLOCK]
        block = np.frombuffer(part.ljust(_BLOCK, b"\0"), dtype="<u4").astype(np.uint32, copy=False).reshape(16, 1)
        flags = (_CHUNK_START if i == 0 else 0) | (_CHUNK_END if i == count - 1 else 0)
        cv = _compress(cv, block, at, len(part), np.array([flags], dtype=np.uint32))
    return np.transpose(cv)


def chunk_cvs(data: bytes | memoryview, first: int) -> Words:
    """Chaining values of consecutive chunks. Only the last one can be short."""
    whole = len(data) // CHUNK
    parts = []
    if whole:
        counters = np.arange(first, first + whole, dtype=np.uint64)
        parts.append(_full_chunks(memoryview(data)[: whole * CHUNK], counters))
    if whole * CHUNK < len(data):
        parts.append(_short_chunk(bytes(data[whole * CHUNK :]), first + whole))
    return np.concatenate(parts) if len(parts) > 1 else parts[0]


def parent_cvs(pairs: Words, flags: Words | None = None) -> Words:
    """Chaining values of parents, given their two children in one row of 16 words."""
    lanes = len(pairs)
    cv = np.repeat(_IV[:, None], lanes, axis=1)
    flags = np.full(lanes, _PARENT_FLAG, dtype=np.uint32) if flags is None else flags
    return np.transpose(_compress(cv, np.ascontiguousarray(pairs.T), np.zeros(lanes, dtype=np.uint64), _BLOCK, flags))


def levels(cvs: Words) -> list[Words]:
    """All levels of a tree up to a single node. An odd node moves up as it is, as in BLAKE3."""
    found = [cvs]
    while len(cvs) > 1:
        paired = len(cvs) // 2
        up = parent_cvs(cvs[: paired * 2].reshape(paired, 16))
        cvs = np.concatenate([up, cvs[-1:]]) if len(cvs) % 2 else up
        found.append(cvs)
    return found


def _split(chunks: int) -> int:
    """Chunks in the left child: the largest power of two that leaves something for the right one."""
    return 1 << (chunks - 1).bit_length() - 1


def _chunks(size: int) -> int:
    return max(1, -(-size // CHUNK))


@dataclass(slots=True)
class _Plan:
    """The parts of a reply in order: parents, and runs of raw chunks."""

    parents: list[tuple[int, int, int]]  # first chunk, chunks, parent above
    leaves: list[tuple[int, int, int]]
    order: list[tuple[bool, int]]


def _plan(size: int, start: int, length: int) -> _Plan:
    first, total = start // CHUNK, _chunks(size)
    end = min(total, -(-(start + length) // CHUNK))
    plan = _Plan([], [], [])
    # A parent above is noted as twice its index, plus one for a right child. The root has none.
    stack = [(0, total, -1)]
    while stack:
        at, chunks, above = stack.pop()
        if at >= end or at + chunks <= first:
            continue
        if first <= at and at + chunks <= end and chunks <= GROUP_CHUNKS:
            plan.order.append((False, len(plan.leaves)))
            plan.leaves.append((at, chunks, above))
            continue
        here = len(plan.parents)
        plan.order.append((True, here))
        plan.parents.append((at, chunks, above))
        left = _split(chunks)
        stack.append((at + left, chunks - left, here * 2 + 1))
        stack.append((at, left, here * 2))
    return plan


def _leaf_bytes(size: int, at: int, chunks: int) -> int:
    return min(size, (at + chunks) * CHUNK) - at * CHUNK


def encoded_len(size: int, start: int, length: int) -> int:
    """Length of the proof and data for a range."""
    plan = _plan(size, start, length)
    return len(plan.parents) * _PARENT + sum(_leaf_bytes(size, at, n) for at, n, _ in plan.leaves)


def decode_range(root: bytes, size: int, start: int, length: int, encoded: bytes) -> bytes:
    """Verify a reply for an aligned range and return its bytes."""
    if length <= 0 or start < 0 or start % CHUNK or start + length > size:
        raise VerificationError("invalid range")
    plan = _plan(size, start, length)
    parents = bytearray()
    data = bytearray()
    at = 0
    for is_parent, i in plan.order:
        if is_parent:
            parents += encoded[at : at + _PARENT]
            at += _PARENT
        else:
            n = _leaf_bytes(size, plan.leaves[i][0], plan.leaves[i][1])
            data += encoded[at : at + n]
            at += n
    if at != len(encoded):
        raise VerificationError("a peer sent a range of the wrong length")
    whole = bytes(data)
    if not (_hash.digest(whole) == root if len(whole) == size else _check(root, plan, bytes(parents), whole)):
        raise VerificationError("a peer sent data that does not match its hash")
    return whole[:length]


def _check(root: bytes, plan: _Plan, raw_parents: bytes, data: bytes) -> bool:
    pairs = np.frombuffer(raw_parents, dtype="<u4").astype(np.uint32, copy=False).reshape(-1, 16)
    children = pairs.reshape(-1, 8)
    flags = np.full(len(pairs), _PARENT_FLAG, dtype=np.uint32)
    flags[0] |= _ROOT  # the plan starts at the root
    above = np.array([p[2] for p in plan.parents])
    expected = np.empty((len(pairs), 8), dtype=np.uint32)
    expected[0] = np.frombuffer(root, dtype="<u4")
    expected[1:] = children[above[1:]]
    if not np.array_equal(parent_cvs(pairs, flags), expected):
        return False
    cvs = chunk_cvs(data, plan.leaves[0][0])  # the leaves of a range follow each other
    by_chunks: dict[int, list[tuple[int, int]]] = {}
    offset = 0
    for _, chunks, parent in plan.leaves:
        by_chunks.setdefault(chunks, []).append((offset, parent))
        offset += chunks
    for chunks, found in by_chunks.items():
        rows = np.concatenate([cvs[o : o + chunks] for o, _ in found]).reshape(len(found), chunks, 8)
        if not np.array_equal(_merge(rows), children[np.array([p for _, p in found])]):
            return False
    return True


def _merge(rows: Words) -> Words:
    """Reduce several trees of the same size, one per row, to their chaining values."""
    while (width := rows.shape[1]) > 1:
        paired = width // 2
        up = parent_cvs(rows[:, : paired * 2].reshape(-1, 16)).reshape(len(rows), paired, 8)
        rows = np.concatenate([up, rows[:, -1:]], axis=1) if width % 2 else up
    return rows[:, 0]


class Outline:
    """The upper part of a file's hash tree, down to groups of 16 KiB. Takes 64 bytes per group."""

    def __init__(self, size: int, read_at: Callable[[int, int], bytes], saved: bytes | None = None) -> None:
        """Read the whole file once, unless the result of `save` is given."""
        self.size = size
        self._read_at = read_at
        if saved is not None:
            self._levels = levels(np.frombuffer(saved, dtype="<u4").astype(np.uint32, copy=False).reshape(-1, 8))
            return
        groups = []
        for start in range(0, size, RANGE):
            data = read_at(start, min(RANGE, size - start))
            whole = len(data) // GROUP
            cvs = chunk_cvs(data, start // CHUNK)
            if whole:
                groups.append(_merge(cvs[: whole * GROUP_CHUNKS].reshape(whole, GROUP_CHUNKS, 8)))
            if whole * GROUP < len(data):
                groups.append(levels(cvs[whole * GROUP_CHUNKS :])[-1])
        self._levels = levels(np.concatenate(groups)) if groups else []

    def save(self) -> bytes:
        """The hashes of all groups, from which the rest follows."""
        return self._levels[0].astype("<u4", copy=False).tobytes() if self._levels else b""

    def belongs_to(self, root: bytes) -> bool:
        """Whether this is the outline of a file with this hash. Only for files of more than one group."""
        if len(self._levels) < 2 or len(self._levels[0]) != -(-self.size // GROUP):  # noqa: PLR2004
            return False
        flags = np.array([_PARENT_FLAG | _ROOT], dtype=np.uint32)
        top = parent_cvs(self._levels[-2].reshape(1, 16), flags)
        return top.astype("<u4", copy=False).tobytes() == root

    def encode_range(self, start: int, length: int) -> bytes:
        """Encode the proof and data of a range that starts at a multiple of 1 KiB."""
        plan = _plan(self.size, start, length)
        out = bytearray()
        inner: dict[int, list[Words]] = {}
        for is_parent, i in plan.order:
            if not is_parent:
                at, chunks, _ = plan.leaves[i]
                out += self._read_at(at * CHUNK, _leaf_bytes(self.size, at, chunks))
                continue
            at, chunks, _ = plan.parents[i]
            left = _split(chunks)
            for child, n in ((at, left), (at + left, chunks - left)):
                out += self._cv(child, n, inner).astype("<u4", copy=False).tobytes()
        return bytes(out)

    def _cv(self, at: int, chunks: int, inner: dict[int, list[Words]]) -> Words:
        level = (chunks - 1).bit_length()
        if at % GROUP_CHUNKS == 0 and (chunks >= GROUP_CHUNKS or at + chunks == _chunks(self.size)):
            level = max(0, level - 4)
            found: Words = self._levels[level][at // GROUP_CHUNKS >> level]
            return found
        group = at // GROUP_CHUNKS
        if group not in inner:
            start = group * GROUP
            inner[group] = levels(chunk_cvs(self._read_at(start, min(GROUP, self.size - start)), group * GROUP_CHUNKS))
        within: Words = inner[group][level][at % GROUP_CHUNKS >> level]
        return within
