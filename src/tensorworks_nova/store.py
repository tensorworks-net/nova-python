"""Where objects and published versions are kept."""

from __future__ import annotations

import contextlib
import json
import os
import sys
import tempfile
import threading
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import IO, TYPE_CHECKING

from blake3 import blake3

from . import _hash
from ._tree import MAX_WHOLE, RANGE
from .errors import ConflictError

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator


@dataclass(frozen=True, slots=True)
class Head:
    """The latest version of an index in a store.

    Attributes:
        index_id: The permanent ID.
        version: Hash of the latest version.
        sequence: Its sequence number.
        next_id: The next free entry ID.
    """

    index_id: str
    version: str
    sequence: int
    next_id: int


class Store(ABC):
    """Keeps objects by their BLAKE3 hash, and the head of each published index.

    Use `MemoryStore` or `DirectoryStore`, or derive your own class, for example for object storage. A store has to
    be safe to use from several threads.
    """

    @abstractmethod
    def size(self, key: bytes) -> int | None:
        """Size of an object, or None if it is not here."""

    @abstractmethod
    def read_at(self, key: bytes, offset: int, length: int) -> bytes:
        """Read part of an object. Fewer bytes come back at its end."""

    @abstractmethod
    def put_stream(self, parts: Iterable[bytes]) -> tuple[bytes, int]:
        """Store an object that arrives in parts. Returns its hash and size."""

    @abstractmethod
    def head(self, index_id: str) -> Head | None:
        """The head of an index."""

    @abstractmethod
    def heads(self) -> list[Head]:
        """The heads of all indexes in this realm."""

    @abstractmethod
    def set_head(self, head: Head, *, expected: str | None) -> None:
        """Replace a head in one step.

        Raises:
            ConflictError: The current version is not `expected`, which is None for a new index.
        """

    @abstractmethod
    def realm(self, mark: bytes | None) -> Store:
        """The separate store for the data under one peering key, named by its commitment.

        None is the public one. Nothing in one realm can be found through another.
        """

    def get(self, key: bytes) -> bytes | None:
        """Read a whole small object."""
        size = self.size(key)
        return None if size is None or size > MAX_WHOLE else self.read_at(key, 0, size)

    def put(self, data: bytes) -> bytes:
        """Store a small object and return its hash."""
        return self.put_stream((data,))[0]

    def outline(self, key: bytes) -> bytes | None:  # noqa: ARG002 - for stores that keep them
        """What `set_outline` kept, or None. A store may leave this out."""
        return None

    def set_outline(self, key: bytes, data: bytes) -> None:  # noqa: B027 - optional
        """Keep the hash tree of a large file, so that a server does not have to read the file to make it again."""


class MemoryStore(Store):
    """Keeps everything in memory."""

    def __init__(self) -> None:
        """Start empty."""
        self._objects: dict[bytes, bytes] = {}
        self._heads: dict[str, Head] = {}
        self._realms: dict[bytes | None, MemoryStore] = {None: self}
        self._lock = threading.Lock()

    def size(self, key: bytes) -> int | None:
        """See `Store.size`."""
        data = self._objects.get(key)
        return None if data is None else len(data)

    def read_at(self, key: bytes, offset: int, length: int) -> bytes:
        """See `Store.read_at`."""
        return self._objects[key][offset : offset + length]

    def put_stream(self, parts: Iterable[bytes]) -> tuple[bytes, int]:
        """See `Store.put_stream`."""
        data = b"".join(parts)
        key = _hash.digest(data)
        self._objects[key] = data
        return key, len(data)

    def head(self, index_id: str) -> Head | None:
        """See `Store.head`."""
        return self._heads.get(index_id)

    def heads(self) -> list[Head]:
        """See `Store.heads`."""
        with self._lock:
            return list(self._heads.values())

    def set_head(self, head: Head, *, expected: str | None) -> None:
        """See `Store.set_head`."""
        with self._lock:
            _check_head(self._heads.get(head.index_id), expected)
            self._heads[head.index_id] = head

    def realm(self, mark: bytes | None) -> MemoryStore:
        """See `Store.realm`."""
        with self._lock:
            if mark not in self._realms:
                inner = MemoryStore()
                inner._realms = self._realms
                self._realms[mark] = inner
            return self._realms[mark]


def _check_head(current: Head | None, expected: str | None) -> None:
    if (current and current.version) != expected:
        raise ConflictError("the index has a newer version than the one this change is based on")


class DirectoryStore(Store):
    """Keeps objects as files in a folder, and survives a crash at any point.

    The folder has its own layout. It is not a data folder of the Nova app.
    """

    def __init__(self, path: str | os.PathLike[str]) -> None:
        """Use a folder, which is created if needed."""
        self._base = self._path = Path(path)
        for name in ("objects", "heads", "tmp"):
            (self._path / name).mkdir(parents=True, exist_ok=True)

    def __repr__(self) -> str:
        """Show the folder."""
        return f"DirectoryStore({str(self._path)!r})"

    def _file(self, key: bytes) -> Path:
        name = key.hex()
        return self._path / "objects" / name[:2] / name[2:]

    def size(self, key: bytes) -> int | None:
        """See `Store.size`."""
        try:
            return self._file(key).stat().st_size
        except FileNotFoundError:
            return None

    def read_at(self, key: bytes, offset: int, length: int) -> bytes:
        """See `Store.read_at`."""
        with self._file(key).open("rb") as file:
            file.seek(offset)
            return file.read(length)

    def put_stream(self, parts: Iterable[bytes]) -> tuple[bytes, int]:
        """See `Store.put_stream`."""
        hasher, size = blake3(), 0
        with self._temporary() as (out, name):
            for part in parts:
                hasher.update(part)
                out.write(part)
                size += len(part)
            key = hasher.digest()
            target = self._file(key)
            if not target.exists():
                _sync(out)
                target.parent.mkdir(exist_ok=True)
                name.replace(target)
        return key, size

    def outline(self, key: bytes) -> bytes | None:
        """See `Store.outline`."""
        try:
            return self._file(key).with_suffix(".tree").read_bytes()
        except FileNotFoundError:
            return None

    def set_outline(self, key: bytes, data: bytes) -> None:
        """See `Store.set_outline`."""
        with self._temporary() as (out, name):
            out.write(data)
            _sync(out)
            name.replace(self._file(key).with_suffix(".tree"))

    @contextlib.contextmanager
    def _temporary(self) -> Iterator[tuple[IO[bytes], Path]]:
        handle, name = tempfile.mkstemp(dir=self._path / "tmp")
        path = Path(name)
        try:
            with os.fdopen(handle, "wb") as out:
                yield out, path
        finally:
            path.unlink(missing_ok=True)

    def _head_file(self, index_id: str) -> Path:
        if _hash.parse(index_id) is None:
            raise ValueError("an index ID has 64 hexadecimal digits")
        return self._path / "heads" / f"{index_id}.json"

    def head(self, index_id: str) -> Head | None:
        """See `Store.head`."""
        try:
            return Head(**json.loads(self._head_file(index_id).read_bytes()))
        except FileNotFoundError:
            return None

    def heads(self) -> list[Head]:
        """See `Store.heads`."""
        found = (self.head(file.stem) for file in sorted((self._path / "heads").glob("*.json")))
        return [head for head in found if head]

    def set_head(self, head: Head, *, expected: str | None) -> None:
        """See `Store.set_head`."""
        with _locked(self._path / "lock"):
            _check_head(self.head(head.index_id), expected)
            with self._temporary() as (out, name):
                out.write(json.dumps(asdict(head)).encode())
                _sync(out)
                name.replace(self._head_file(head.index_id))

    def realm(self, mark: bytes | None) -> DirectoryStore:
        """See `Store.realm`."""
        inner = DirectoryStore(self._base / "private" / mark.hex() if mark else self._base)
        inner._base = self._base
        return inner


def _sync(out: IO[bytes]) -> None:
    out.flush()
    os.fsync(out.fileno())
    out.close()  # Windows cannot move an open file


@contextlib.contextmanager
def _locked(path: Path) -> Iterator[None]:
    """Keep other processes and threads out. The system releases the lock if this process ends."""
    with path.open("a+b") as file:
        if sys.platform == "win32":
            import msvcrt  # noqa: PLC0415

            file.seek(0)
            msvcrt.locking(file.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                file.seek(0)
                msvcrt.locking(file.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl  # noqa: PLC0415

            fcntl.flock(file, fcntl.LOCK_EX)
            yield


def file_parts(path: str | os.PathLike[str]) -> Iterator[bytes]:
    """Read a file in parts of 1 MiB."""
    with Path(path).open("rb") as file:
        while part := file.read(RANGE):
            yield part
