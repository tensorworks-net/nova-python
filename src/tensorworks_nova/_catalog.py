"""The directory of a version and its two trees (sections 3, 3.1 and 3.2)."""

from __future__ import annotations

from bisect import bisect_left
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from . import _cbor, _hash
from ._tree import RANGE
from .entry import MAX_SIZE
from .errors import ProtocolError, VerificationError

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

FORMAT = 3
LEAF = 128
MAX_DEPTH = 32
MAX_NODE = 32768
_MAX_CONTENT = 1 << 52
_MAX_HINT = 65536
_MAX_BLOCK = 64 << 20
_HEX = "0123456789abcdef"
_DIGESTS = {"sha1": 20, "blake3": 32, "sha256-tree": 33}


@dataclass(frozen=True, slots=True)
class Link:
    """A subtree: its hash and how many items it holds."""

    root: bytes
    count: int

    def to_wire(self) -> dict[str, Any]:
        """The encoded fields."""
        return {"root": self.root, "count": self.count}

    @classmethod
    def from_wire(cls, value: Any) -> Link:
        """Read the fields."""
        if not isinstance(value, dict) or value.keys() != {"root", "count"} or not _is_u64(value["count"]):
            raise ProtocolError("a link in the catalog is malformed")
        return cls(_hash.expect(value["root"], "a link"), value["count"])


def _is_u64(value: Any) -> bool:
    return type(value) is int and value >= 0


@dataclass(frozen=True, slots=True)
class Directory:
    """The root of a version's catalog."""

    schema: bytes
    metadata: Link
    content: Link
    bridged: int = 0
    external_only: int = 0

    def encode(self) -> bytes:
        """The stored object."""
        return _cbor.encode(
            {
                "format": FORMAT,
                "schema": self.schema,
                "metadata": self.metadata.to_wire(),
                "content": self.content.to_wire(),
                "bridged": self.bridged,
                "external_only": self.external_only,
            }
        )

    @classmethod
    def decode(cls, data: bytes, *, count: int, private: bool) -> Directory:
        """Read the directory of a version with `count` entries."""
        value = _cbor.decode(data)
        fields = {"format", "schema", "metadata", "content", "bridged", "external_only"}
        if not isinstance(value, dict) or value.keys() != fields or value["format"] != FORMAT:
            raise ProtocolError("the directory of this version has an unsupported format")
        if not _is_u64(value["bridged"]) or not _is_u64(value["external_only"]):
            raise ProtocolError("the directory of this version is malformed")
        found = cls(
            _hash.expect(value["schema"], "the schema"),
            Link.from_wire(value["metadata"]),
            Link.from_wire(value["content"]),
            value["bridged"],
            value["external_only"],
        )
        foreign = found.bridged + found.external_only
        if found.metadata.count != count or found.content.count > _MAX_CONTENT or foreign > count:
            raise VerificationError("the directory does not match its signed version")
        if private and foreign:
            raise VerificationError("a private index cannot use external sources")
        return found


@dataclass(frozen=True, slots=True)
class FileItem:
    """An item of the metadata tree."""

    id: int
    added_at: int
    manifest: bytes


@dataclass(frozen=True, slots=True)
class RangeItem:
    """One MiB of a native file, in the content tree."""

    root: bytes
    size: int
    start: int


@dataclass(frozen=True, slots=True)
class BlockItem:
    """A block of an external source, in the content tree. This package does not fetch these."""

    raw: dict[str, Any]


Item = FileItem | RangeItem | BlockItem


def file_key(entry_id: int) -> str:
    """Where an entry is in the metadata tree."""
    return _hash.derive("nova metadata v3", entry_id.to_bytes(8, "big")).hex()


def range_key(root: bytes, start: int) -> str:
    """Where a range is in the content tree."""
    return _hash.derive("nova range v3", root + start.to_bytes(8, "big")).hex()


def _is(value: Any, *fields: str) -> bool:
    return isinstance(value, dict) and value.keys() == set(fields)


def _read_item(value: Any, *, content: bool) -> tuple[str, Item]:
    if not isinstance(value, dict) or len(value) != 1:
        raise ProtocolError("an item in the catalog is malformed")
    ((tag, v),) = value.items()
    if tag == "file" and not content and _is(v, "id", "added_at", "manifest"):
        if _is_u64(v["id"]) and 0 < v["id"] < 1 << 63 and _is_u64(v["added_at"]) and v["added_at"] < 1 << 63:
            return file_key(v["id"]), FileItem(v["id"], v["added_at"], _hash.expect(v["manifest"], "an entry"))
    elif tag == "range" and content and _is(v, "root", "size", "start"):
        root = _hash.expect(v["root"], "a range")
        if _is_u64(v["size"]) and _is_u64(v["start"]) and v["start"] < v["size"] <= MAX_SIZE and not v["start"] % RANGE:
            return range_key(root, v["start"]), RangeItem(root, v["size"], v["start"])
    elif tag == "block" and content and _is(v, "block", "hint", "hint_size", "ordinal"):
        _hash.expect(v["hint"], "a hint")
        if _is_u64(v["hint_size"]) and 1 <= v["hint_size"] <= _MAX_HINT and _is_u64(v["ordinal"]):
            return _block_key(v["block"]), BlockItem(v)
    raise ProtocolError("an item in the catalog is malformed")


def _block_key(block: Any) -> str:
    if _is(block, "algorithm", "digest", "size"):
        algorithm, block_digest, size = block["algorithm"], block["digest"], block["size"]
        if (
            isinstance(algorithm, str)
            and 1 <= len(algorithm) <= 24  # noqa: PLR2004
            and all(c in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in algorithm)
            and isinstance(block_digest, bytes)
            and 1 <= len(block_digest) <= 64  # noqa: PLR2004
            and len(block_digest) == _DIGESTS.get(algorithm, len(block_digest))
            and _is_u64(size)
            and 1 <= size <= _MAX_BLOCK
        ):
            return _hash.derive("nova block v3", _cbor.encode(block)).hex()
    raise ProtocolError("a block in the catalog is malformed")


def read_node(data: bytes, link: Link, prefix: str, *, content: bool) -> dict[str, Link] | list[Item]:
    """Verify a node. A branch gives its children by digit, a leaf its items."""
    if _hash.digest(data) != link.root:
        raise VerificationError("a part of the catalog does not match its hash")
    if len(data) > MAX_NODE:
        raise ProtocolError("a part of the catalog is too large")
    value = _cbor.decode(data)
    if _is(value, "branch") and isinstance(value["branch"], list):
        return _read_branch(value["branch"], link, prefix)
    if not _is(value, "leaf") or not isinstance(value["leaf"], list):
        raise ProtocolError("a part of the catalog is malformed")
    if len(value["leaf"]) > LEAF or len(value["leaf"]) != link.count:
        raise VerificationError("a part of the catalog has the wrong number of items")
    items = []
    last = ""
    for raw in value["leaf"]:
        key, item = _read_item(raw, content=content)
        if key <= last or not key.startswith(prefix):
            raise VerificationError("an item in the catalog is in the wrong place")
        last = key
        items.append(item)
    return items


def _read_branch(rows: list[Any], link: Link, prefix: str) -> dict[str, Link]:
    if not 1 <= len(rows) <= len(_HEX) or len(prefix) >= MAX_DEPTH:
        raise ProtocolError("a part of the catalog has an invalid depth or number of branches")
    children: dict[str, Link] = {}
    last = -1
    for row in rows:
        if not _is(row, "digit", "link") or not _is_u64(row["digit"]) or not last < row["digit"] < len(_HEX):
            raise ProtocolError("a part of the catalog is malformed")
        last = row["digit"]
        child = Link.from_wire(row["link"])
        if not child.count:
            raise ProtocolError("a part of the catalog is empty")
        children[_HEX[last]] = child
    if sum(c.count for c in children.values()) != link.count:
        raise VerificationError("the parts of the catalog do not add up")
    return children


def build(items: Iterable[tuple[str, dict[str, Any]]], depth: int, put: Callable[[bytes], bytes]) -> Link:
    """Store a tree of items, given with their keys, and return its root."""
    rows = sorted(dict(items).items())
    keys = [key for key, _ in rows]

    def subtree(prefix: str, start: int, end: int) -> Link:
        count = end - start
        if count <= LEAF and (not count or len(prefix) >= depth):
            data = _cbor.encode({"leaf": [value for _, value in rows[start:end]]})
            if len(data) <= MAX_NODE:
                return Link(put(data), count)
        children = []
        for digit, char in enumerate(_HEX):
            below = prefix + char
            stop = bisect_left(keys, below + "g", start, end)
            if stop > start:
                children.append({"digit": digit, "link": subtree(below, start, stop).to_wire()})
            start = stop
        return Link(put(_cbor.encode({"branch": children})), count)

    return subtree("", 0, len(rows))


def file_row(entry_id: int, added_at: int, manifest: bytes) -> tuple[str, dict[str, Any]]:
    """An item for the metadata tree, with its key."""
    return file_key(entry_id), {"file": {"id": entry_id, "added_at": added_at, "manifest": manifest}}


def range_rows(root: bytes, size: int) -> Iterable[tuple[str, dict[str, Any]]]:
    """The items of a native file for the content tree, with their keys."""
    for start in range(0, size, RANGE):
        yield range_key(root, start), {"range": {"root": root, "size": size, "start": start}}
