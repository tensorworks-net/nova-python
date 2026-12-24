"""Entries of an index: files, folders and other indexes (sections 3.3 to 3.5)."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from . import _cbor, _hash
from .errors import ProtocolError
from .schema import Json, thaw

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

_TYPE = 4
MAX_SIZE = (1 << 56) - 1
MAX_NAME = 4096
MAX_FILES = 250_000
MAX_LIST = 64 << 20
MAX_WORDS = 16 << 10
_MAX_WORD = 128
_TORRENT_INSIDE = {"usenet", "mirrors"}


@dataclass(frozen=True, slots=True)
class FileList:
    """Where the list of files in a folder is stored."""

    root: bytes
    size: int
    count: int
    words: str
    plain: bytes | None = None


@dataclass(frozen=True, slots=True)
class FolderFile:
    """One file in a folder.

    Attributes:
        path: Relative path with `/` between its parts.
        size: Size in bytes.
        root: BLAKE3 hash of the stored file, or None if only an external source has it.
        plain: In an encrypted index, the hash of the file before encryption.
        number: Position in the folder's torrent, if there is one.
    """

    path: str
    size: int
    root: bytes | None
    plain: bytes | None = None
    number: int | None = None

    @property
    def name(self) -> str:
        """The last part of the path."""
        return self.path.rpartition("/")[2]


@dataclass(frozen=True, slots=True)
class Entry:
    """A file, a folder or another index.

    Attributes:
        id: Permanent number in its index.
        name: File name. It comes from the publisher, so do not use it as a path. `Index.download` cleans it.
        size: Size in bytes. For a folder, the sum of its files.
        added_at: When it was added, in Unix seconds.
        fields: Metadata.
        root: BLAKE3 hash of the stored file. None for folders, indexes and files that only an external source has.
        plain: In an encrypted index, the hash of the file before encryption.
        source: External source as `{kind: value}`, as it was published.
        files: For a folder, where its list is stored. Use `Index.files` to read it.
    """

    id: int
    name: str
    size: int
    added_at: int
    fields: Mapping[str, Json] = field(default_factory=dict)
    root: bytes | None = None
    plain: bytes | None = None
    source: Mapping[str, Json] | None = None
    files: FileList | None = None

    @property
    def is_folder(self) -> bool:
        """Whether this is a folder."""
        return self.files is not None

    @property
    def is_index(self) -> bool:
        """Whether this stands for another index."""
        return self.source is not None and "index" in self.source

    @property
    def index_id(self) -> str | None:
        """The ID of the index that this entry stands for."""
        return self.source["index"]["id"].hex() if self.source and self.is_index else None

    def matches(self, words: Iterable[str]) -> bool:
        """Whether every word starts a word of the name, the fields or the paths in the folder."""
        text = f"{self.name} {json.dumps(thaw(self.fields), ensure_ascii=False)}"
        if self.files:
            text += " " + self.files.words
        tokens = set(split_words(text))
        return all(any(token.startswith(word) for token in tokens) for word in words)

    def to_record(self) -> bytes:
        """The manifest object, before encryption."""
        record: dict[str, Any] = {"name": self.name, "size": self.size, "fields": thaw(self.fields)}
        record |= {k: v for k, v in (("root", self.root), ("plain", self.plain)) if v is not None}
        if self.source is not None:
            record["source"] = thaw(self.source)
        if self.files:
            f = self.files
            record["files"] = {"root": f.root, "size": f.size, "count": f.count, "words": f.words}
            if f.plain is not None:
                record["files"]["plain"] = f.plain
        return bytes((_TYPE,)) + _cbor.encode(record)

    @classmethod
    def from_record(cls, entry_id: int, added_at: int, record: bytes) -> Entry:
        """Read a manifest object and check it."""
        if record[:1] != bytes((_TYPE,)):
            raise ProtocolError("this object is not an entry")
        value = _cbor.decode(record[1:])
        required, optional = {"name", "size", "fields"}, {"root", "plain", "source", "files"}
        if not isinstance(value, dict) or not required <= value.keys() <= required | optional:
            raise ProtocolError("an entry is malformed")
        if not isinstance(value["name"], str) or not all(
            isinstance(value.get(k, {}), dict) for k in ("fields", "source")
        ):
            raise ProtocolError("an entry is malformed")
        hashes = {k: _hash.expect(value[k], f"the {k} of an entry") for k in ("root", "plain") if k in value}
        entry = cls(
            id=entry_id,
            name=value["name"],
            size=value["size"],
            added_at=added_at,
            fields=value["fields"],
            root=hashes.get("root"),
            plain=hashes.get("plain"),
            source=value.get("source"),
            files=_file_list(value["files"]) if "files" in value else None,
        )
        entry.validate()
        return entry

    def validate(self) -> None:
        """Check the rules that hold for entries of every index."""
        if not 0 < len(self.name.encode()) <= MAX_NAME or "\0" in self.name or not _natural(self.size, MAX_SIZE):
            raise ProtocolError("an entry has an invalid name, size or fields")
        _check_json(self.fields)
        if self.files is not None and (self.root is not None or self.plain is not None):
            raise ProtocolError("a folder also claims to be a file")
        if self.files is None and self.root is None and self.source is None:
            raise ProtocolError("an entry has no contents")
        if self.source is not None:
            self._check_source(self.source)

    def _check_source(self, source: Mapping[str, Json]) -> None:
        if len(source) != 1:
            raise ProtocolError("the source of an entry is malformed")
        if "index" not in source:
            return
        value = source["index"]
        if not isinstance(value, Mapping) or value.keys() != {"id", "version"}:
            raise ProtocolError("a listed index is malformed")
        for part in value.values():
            _hash.expect(part, "a listed index")
        if self.root is not None or self.plain is not None or self.files is not None or self.size:
            raise ProtocolError("a listed index also claims to be a file")


def _natural(value: Any, most: int) -> bool:
    return type(value) is int and 0 <= value <= most


def _check_json(value: Json) -> None:
    if isinstance(value, bytes):
        raise ProtocolError("fields cannot hold byte strings")
    if isinstance(value, Mapping):
        for v in value.values():
            _check_json(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _check_json(v)


def _file_list(value: Any) -> FileList:
    required = {"root", "size", "count", "words"}
    if not isinstance(value, dict) or not required <= value.keys() <= required | {"plain"}:
        raise ProtocolError("the file list of a folder is malformed")
    words = value["words"]
    if (
        not _natural(value["size"], MAX_LIST)
        or not _natural(value["count"], MAX_FILES)
        or not value["size"]
        or not value["count"]
        or not isinstance(words, str)
        or len(words.encode()) > MAX_WORDS
    ):
        raise ProtocolError("the file list of a folder is malformed")
    plain = _hash.expect(value["plain"], "a file list") if "plain" in value else None
    return FileList(_hash.expect(value["root"], "a file list"), value["size"], value["count"], words, plain)


def valid_path(path: str) -> bool:
    """Whether a folder can contain a file with this path."""
    return (
        len(path.encode()) <= MAX_NAME
        and "\0" not in path
        and all(part not in {"", ".", ".."} for part in path.split("/"))
    )


def _check_files(files: Sequence[FolderFile], *, torrent: bool, encrypted: bool) -> None:
    if not 1 <= len(files) <= MAX_FILES:
        raise ProtocolError(f"a folder holds 1 to {MAX_FILES} files")
    last = b""
    for f in files:
        if not valid_path(f.path) or not _natural(f.size, MAX_SIZE):
            raise ProtocolError("a file in a folder has an invalid path or size")
        order = f.path.encode()
        if order <= last:
            raise ProtocolError("the files of a folder are repeated or out of order")
        last = order
        if (
            (f.number is not None) != torrent
            or (f.plain is not None) != encrypted
            or (f.root is None and (not torrent or encrypted))
        ):
            raise ProtocolError("a file in a folder does not match its source or encryption")


def encode_files(files: Iterable[FolderFile], *, encrypted: bool) -> bytes:
    """The stored list of a folder without a torrent, before encryption."""
    files = sorted(files, key=lambda f: f.path.encode())
    _check_files(files, torrent=False, encrypted=encrypted)
    rows = []
    for f in files:
        row: dict[str, Any] = {"path": f.path, "size": f.size, "root": f.root}
        rows.append(row | ({"plain": f.plain} if f.plain is not None else {}))
    data = _cbor.encode(rows)
    if len(data) > MAX_LIST:
        raise ProtocolError("the file list of this folder is larger than 64 MiB")
    return data


def decode_files(data: bytes, entry: Entry, *, encrypted: bool) -> tuple[FolderFile, ...]:
    """Read the list of a folder and check it against its entry."""
    rows = _cbor.decode(data, limit=MAX_LIST)
    if not isinstance(rows, list) or entry.files is None or len(rows) != entry.files.count:
        raise ProtocolError("the file list of a folder does not match its entry")
    files = []
    for row in rows:
        if not isinstance(row, dict) or not {"path", "size"} <= row.keys() <= {"path", "size", "root", "plain", "file"}:
            raise ProtocolError("the file list of a folder is malformed")
        hashes = {k: _hash.expect(row[k], "a file in a folder") for k in ("root", "plain") if k in row}
        if not isinstance(row["path"], str) or not _natural(row["size"], MAX_SIZE):
            raise ProtocolError("the file list of a folder is malformed")
        if "file" in row and not _natural(row["file"], (1 << 64) - 1):
            raise ProtocolError("the file list of a folder is malformed")
        files.append(FolderFile(row["path"], row["size"], hashes.get("root"), hashes.get("plain"), row.get("file")))
    _check_files(files, torrent=_has_torrent(entry.source), encrypted=encrypted)
    if sum(f.size for f in files) != entry.size:
        raise ProtocolError("the size of a folder does not match its files")
    return tuple(files)


def _has_torrent(source: Mapping[str, Json] | None) -> bool:
    if source is None:
        return False
    ((kind, value),) = source.items()
    if kind in _TORRENT_INSIDE:
        return isinstance(value, Mapping) and value.get("torrent") is not None
    return True


def split_words(text: str) -> list[str]:
    """Lowercase words, split at everything that is not a letter or digit."""
    return "".join(c if c.isalnum() else " " for c in text.lower()).split()


def folder_words(files: Iterable[FolderFile]) -> str:
    """Search terms from the paths in a folder, in at most 16 KiB."""
    found: set[str] = set()
    used = 0
    for f in files:
        for word in split_words(f.path):
            size = len(word.encode())
            if size > _MAX_WORD or word in found:
                continue
            if used + size + 1 > MAX_WORDS:
                return " ".join(sorted(found))
            used += size + 1
            found.add(word)
    return " ".join(sorted(found))
