"""What a server offers from a store: objects, ranges, heads and inventories, separately for each realm."""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import TYPE_CHECKING

from . import _catalog, _hash, _rpc
from ._tree import CHUNK, GROUP, MAX_ENCODED, MAX_WHOLE, RANGE, Outline
from .access import alias, peering_mark
from .errors import NovaError
from .version import Version

if TYPE_CHECKING:
    from collections.abc import Iterator

    from .access import SecretKey
    from .store import Store

_REFRESH = 1.0
_CACHED = 64 << 20  # bytes of outlines kept in memory
_WARM = 8 << 20  # larger files get their outline before anyone asks
_GATHERING = 1.0  # seconds after which a batch goes out as it is, so that the reader does not give up
_ABSENT = b"\xff" * 4


@dataclass(frozen=True, slots=True)
class _Heads:
    by_topic: dict[bytes, tuple[bytes, int, bytes]]  # alias of the index, sequence, version
    by_partition: dict[bytes, bytes]


class Library:
    """One realm of a store."""

    def __init__(self, store: Store, key: SecretKey | None) -> None:
        """`key` is the peering key of the realm, or None for public data."""
        self.store = store.realm(peering_mark(key))
        self._key = key
        self._lock = threading.Lock()
        self._heads: tuple[float, _Heads] | None = None
        self._outlines: OrderedDict[bytes, Outline] = OrderedDict()
        self._making: dict[bytes, threading.Lock] = {}

    def _current(self) -> _Heads:
        with self._lock:
            if self._heads and time.monotonic() - self._heads[0] < _REFRESH:
                return self._heads[1]
        topics, partitions = {}, {}
        for head in self.store.heads():
            version = bytes.fromhex(head.version)
            hidden = alias(self._key, bytes.fromhex(head.index_id))
            topics[_rpc.topic(hidden)] = (hidden, head.sequence, version)
            partitions[_rpc.partition(alias(self._key, version))] = version
        found = _Heads(topics, partitions)
        with self._lock:
            self._heads = (time.monotonic(), found)
        return found

    def newer_than(self, topic: bytes, sequence: int) -> tuple[int, str] | None:
        """The announcement for someone with an older version of an index."""
        head = self._current().by_topic.get(topic)
        if head is None or head[1] <= sequence:
            return None
        return head[1], _rpc.seal_head(*head).hex()

    def call(self, token: bytes, request: bytes) -> bytes:
        """Answer a remote procedure. An empty reply refuses it."""
        try:
            if request == _rpc.HEAD:
                head = self._current().by_topic.get(token)
                return _rpc.head_reply(*head) if head else b""
            version = self._current().by_partition.get(token)
            asked = _rpc.Have.decode(request)
            if version is None or asked is None:
                return b""
            items = self._leaf(version, asked)
        except NovaError:
            return b""
        held = bytes(i for i, item in enumerate(items or ()) if self._holds(item))
        return _rpc.have_reply(version, request, held) if items is not None else b""

    def _holds(self, item: _catalog.Item) -> bool:
        if isinstance(item, _catalog.FileItem):
            return self.store.size(item.manifest) is not None
        return isinstance(item, _catalog.RangeItem) and self.store.size(item.root) == item.size

    def _object(self, key: bytes) -> bytes:
        data = self.store.get(key)
        if data is None:
            raise NovaError("an object is not in the store")
        return data

    def _directory(self, version: bytes) -> _catalog.Directory:
        signed = Version.decode(self._object(version))
        private = signed.peering is not None or signed.encryption is not None
        return _catalog.Directory.decode(self._object(signed.directory), count=signed.count, private=private)

    def _leaf(self, version: bytes, asked: _rpc.Have) -> list[_catalog.Item] | None:
        directory = self._directory(version)
        link = directory.content if asked.content else directory.metadata
        for depth in range(len(asked.prefix) + 1):
            prefix = asked.prefix[:depth]
            node = _catalog.read_node(self._object(link.root), link, prefix, content=asked.content)
            if isinstance(node, list):
                return node
            if depth == len(asked.prefix) or asked.prefix[depth] not in node:
                return None
            link = node[asked.prefix[depth]]
        return None

    # Bytes

    def whole(self, key: bytes) -> bytes:
        """Encode a whole object with its size, or refuse with an empty reply."""
        size = self.store.size(key)
        if size is None or size > MAX_WHOLE:
            return b""
        return size.to_bytes(8, "big") + (self._encode(key, size, 0, size) if size else b"")

    def batch(self, keys: bytes) -> bytes:
        """The objects with these hashes, as many as fit into one reply."""
        reply = bytearray()
        deadline = time.monotonic() + _GATHERING
        for at in range(0, len(keys), _hash.LEN):
            data = self.store.get(keys[at : at + _hash.LEN])
            size = 4 + len(data or b"")
            if reply and (len(reply) + size > MAX_ENCODED or time.monotonic() > deadline):
                break
            reply += _ABSENT if data is None else len(data).to_bytes(4, "big") + data
        return bytes(reply)

    def range(self, key: bytes, start: int, length: int) -> bytes:
        """Encode part of a file, or refuse with an empty reply."""
        size = self.store.size(key)
        if size is None or start % CHUNK or not 0 < length <= RANGE or start + length > size:
            return b""
        return self._encode(key, size, start, length)

    def _encode(self, key: bytes, size: int, start: int, length: int) -> bytes:
        if start == 0 and length == size <= GROUP:
            return self.store.read_at(key, 0, size)
        return self._outline(key, size).encode_range(start, length)

    def _outline(self, key: bytes, size: int) -> Outline:
        with self._lock:
            if key in self._outlines:
                self._outlines.move_to_end(key)
                return self._outlines[key]
            making = self._making.setdefault(key, threading.Lock())
        with making:  # one thread reads the file, and the others wait for it
            with self._lock:
                if key in self._outlines:
                    return self._outlines[key]
            outline = self._make(key, size)
            with self._lock:
                self._outlines[key] = outline
                self._making.pop(key, None)
                while len(self._outlines) > 1 and sum(o.size // GROUP * 64 for o in self._outlines.values()) > _CACHED:
                    self._outlines.popitem(last=False)
        return outline

    def _make(self, key: bytes, size: int) -> Outline:
        def read(offset: int, length: int) -> bytes:
            return self.store.read_at(key, offset, length)

        if size > RANGE and (saved := self.store.outline(key)) is not None and len(saved) == -(-size // GROUP) * 32:
            outline = Outline(size, read, saved)
            if outline.belongs_to(key):
                return outline
        outline = Outline(size, read)
        if size > RANGE:
            self.store.set_outline(key, outline.save())
        return outline

    def warm(self) -> Iterator[None]:
        """Prepare large files of the current versions, one at a time."""
        for version in self._current().by_partition.values():
            try:
                directory = self._directory(version)
                yield from self._warm_tree(directory.content)
            except (NovaError, OSError):
                continue

    def _warm_tree(self, link: _catalog.Link, prefix: str = "") -> Iterator[None]:
        node = _catalog.read_node(self._object(link.root), link, prefix, content=True)
        if isinstance(node, dict):
            for digit, child in node.items():
                yield from self._warm_tree(child, prefix + digit)
            return
        for item in node:
            if isinstance(item, _catalog.RangeItem) and item.size > _WARM and self.store.size(item.root) == item.size:
                if self.store.outline(item.root) is None:
                    self._outline(item.root, item.size)
                yield
