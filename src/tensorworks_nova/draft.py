"""Making and publishing versions of your own indexes."""

from __future__ import annotations

import os
import time
from collections.abc import Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING

from blake3 import blake3

from . import _catalog, _hash
from ._channel import Identity
from ._fetch import Fetcher, Pool
from ._tree import RANGE
from .access import IndexKeys, RecordCipher, encryption_mark, peering_mark
from .authority import Policy, approve
from .entry import MAX_LIST, Entry, FileList, FolderFile, decode_files, encode_files, folder_words, valid_path
from .errors import (
    AccessError,
    ConflictError,
    NotFoundError,
    PermissionDeniedError,
    PublishError,
    UnchangedError,
    VerificationError,
)
from .index import Index
from .schema import Config, FieldType, Json, Semantics, thaw
from .store import Head, file_parts
from .version import Version, sign_single, valid_name, verify_chain

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

    from .keys import Signer
    from .store import Store

_MAX_RECORD = 65536


class Draft:
    """A working copy of an index: change it, then publish the next version.

    Make one with `Draft.create`, `Draft.open` or `Draft.checkout`. Files that you add go into the store at once.
    Everything else stays in memory until `publish`. If publishing fails, the draft and the published index stay as
    they were.

    A draft is not safe to use from several threads at the same time.
    """

    def __init__(self, store: Store, name: str, config: Config, keys: IndexKeys) -> None:
        """Use the class methods instead."""
        self._store = store.realm(peering_mark(keys.peering))
        self._keys = keys
        self._cipher = RecordCipher(keys.encryption) if keys.encryption else None
        self._private = keys != IndexKeys()
        self._config = config
        self._entries: dict[int, Entry] = {}
        self._next_id = 1
        self._parent: Version | None = None
        self.name = name

    def __repr__(self) -> str:
        """Show what it is."""
        after = f"after version {self._parent.sequence}" if self._parent else "not published"
        return f"<Draft {self.name!r}, {len(self._entries)} entries, {after}>"

    @classmethod
    def create(
        cls,
        store: Store,
        name: str,
        *,
        schema: Mapping[str, FieldType] | None = None,
        semantics: Semantics | None = None,
        keys: IndexKeys | None = None,
    ) -> Draft:
        """Start a new index.

        Args:
            store: Where files and published versions are kept.
            name: Up to 60 characters. Everyone who can find the index sees it, also if it is encrypted.
            schema: Types of metadata fields.
            semantics: Meaning of the fields and entries.
            keys: Restrict the index. This cannot be changed later.
        """
        _check_name(name)
        config = Config(dict(schema or {}), semantics or Semantics())
        config.validate()
        return cls(store, name, config, keys or IndexKeys())

    @classmethod
    def open(cls, store: Store, index_id: str, *, keys: IndexKeys | None = None) -> Draft:
        """Continue an index that was published from this store.

        Raises:
            NotFoundError: The store has no such index. For a private one, this also happens without its key.
        """
        keys = keys or IndexKeys()
        inner = store.realm(peering_mark(keys.peering))
        head = inner.head(index_id.lower())
        if head is None:
            raise NotFoundError(f"this store has no index {index_id}")
        fetcher = _local(inner)
        chain = verify_chain(Version.decode(fetcher.object(bytes.fromhex(head.version))), fetcher.object)
        return cls._load(store, Index(chain, fetcher, keys), head.next_id)

    @classmethod
    def checkout(cls, store: Store, index: Index) -> Draft:
        """Continue an index that you follow. To publish it, you need keys that its policy accepts.

        This copies the metadata into the store, not the files, and makes this version the latest one there.

        Raises:
            ConflictError: The store has a version of this index that the followed one does not continue from.
        """
        draft = cls._load(store, index, None)
        known = draft._store.head(index.id)  # noqa: SLF001 - same class
        if known and known.version not in {v.id for v in index.history}:
            raise ConflictError("the store has another history of this index, or a newer version")
        draft._set_head(index.version, known.version if known else None)  # noqa: SLF001 - same class
        return draft

    @classmethod
    def _load(cls, store: Store, index: Index, next_id: int | None) -> Draft:
        if not index.readable:
            raise AccessError("this index is encrypted, and its encryption key was not given")
        draft = cls(store, index.name, index.config, index.keys)
        for version in index.history:
            draft._store.put(version.encode())
        if next_id is None:  # what is read from here on also goes into the store
            index = Index(list(index.history), index._fetcher.saving_to(draft._store), index.keys)  # noqa: SLF001
        for entry in index:
            draft._entries[entry.id] = entry
            if entry.files:
                draft._store.put_stream(index._ranges(entry.files.root, entry.files.size, 0))  # noqa: SLF001
        authority = index.version.authority
        draft._parent = index.version
        draft._next_id = authority.next_id if authority else next_id or _next_id(index)
        if any(entry_id >= draft._next_id for entry_id in draft._entries):
            raise VerificationError("an entry has an ID that the index has not given out yet")
        return draft

    # Reading

    @property
    def index_id(self) -> str | None:
        """The permanent ID, or None before the first version is published."""
        return self._parent.index_id if self._parent else None

    @property
    def version(self) -> Version | None:
        """The published version that this draft continues."""
        return self._parent

    @property
    def entries(self) -> tuple[Entry, ...]:
        """All entries by ascending ID."""
        return tuple(self._entries[i] for i in sorted(self._entries))

    def __len__(self) -> int:
        """Number of entries."""
        return len(self._entries)

    def __bool__(self) -> bool:
        """A draft is true even without entries."""
        return True

    def _entry(self, entry_id: int) -> Entry:
        try:
            return self._entries[entry_id]
        except KeyError:
            raise NotFoundError(f"there is no entry {entry_id}") from None

    # Changes

    def _store_file(self, parts: Iterable[bytes], plain: bytes) -> tuple[bytes, int, bytes | None]:
        """Store a file, encrypted if the index is. Returns its stored hash, size and plaintext hash."""
        if self._cipher is None:
            root, size = self._store.put_stream(parts)
            return root, size, None
        root, size = self._store.put_stream(self._cipher.seal_stream(plain, parts))
        return root, size, plain

    def _store_path(self, path: Path) -> tuple[bytes, int, bytes | None]:
        if self._cipher is None:
            return *self._store.put_stream(file_parts(path)), None
        # The key of an encrypted file depends on its hash, so read it twice.
        plain = _file_hash(path)
        return self._store_file(_unchanged(path, plain), plain)

    def _add(self, name: str, fields: Mapping[str, Json] | None, **contents: object) -> Entry:
        entry = Entry(self._next_id, name, added_at=int(time.time()), fields=_copy(fields), **contents)  # type: ignore[arg-type]
        self._check(entry)
        self._entries[entry.id] = entry
        self._next_id += 1
        return entry

    def _check(self, entry: Entry) -> None:
        entry.validate()
        self._config.check_fields(entry.fields)
        self._record(entry)

    def _record(self, entry: Entry) -> bytes:
        record = entry.to_record()
        sealed = self._cipher.seal(record) if self._cipher else record
        if len(record) > _MAX_RECORD or len(sealed) > _MAX_RECORD:
            raise PublishError(f"the metadata of {entry.name!r} is larger than 64 KiB")
        return sealed

    def add_bytes(self, name: str, data: bytes, *, fields: Mapping[str, Json] | None = None) -> Entry:
        """Add a file from memory."""
        parts = (data[at : at + RANGE] for at in range(0, len(data), RANGE))
        root, size, plain = self._store_file(parts, _hash.digest(data))
        return self._add(name, fields, size=size, root=root, plain=plain)

    def add_file(
        self, path: str | os.PathLike[str], *, name: str | None = None, fields: Mapping[str, Json] | None = None
    ) -> Entry:
        """Add a file from disk. The store keeps its own copy."""
        source = Path(path)
        root, size, plain = self._store_path(source)
        return self._add(name or source.name, fields, size=size, root=root, plain=plain)

    def add_folder(
        self,
        source: str | os.PathLike[str] | Mapping[str, bytes | os.PathLike[str]],
        *,
        name: str | None = None,
        fields: Mapping[str, Json] | None = None,
    ) -> Entry:
        """Add a folder as one entry.

        Args:
            source: A folder on disk, or a mapping of relative paths to contents or files. Symbolic links and empty
                folders are left out.
            name: Name of the entry. Required for a mapping.
            fields: Metadata of the folder as a whole.
        """
        if isinstance(source, Mapping):
            if not name:
                raise ValueError("a folder that is made from a mapping needs a name")
            contents = dict(source)
        else:
            base = Path(source)
            name = name or base.resolve().name
            contents = {p.relative_to(base).as_posix(): p for p in _walk(base)}
        if not contents or not all(map(valid_path, contents)):
            raise PublishError("a folder needs at least one file, and relative paths without '.' or '..'")
        files = []
        for path, data in contents.items():
            if isinstance(data, bytes):
                stored = self._store_file(
                    (data[at : at + RANGE] for at in range(0, len(data), RANGE)), _hash.digest(data)
                )
            else:
                stored = self._store_path(Path(data))
            files.append(FolderFile(path, stored[1], stored[0], stored[2]))
        files.sort(key=lambda f: f.path.encode())
        listed = encode_files(files, encrypted=self._cipher is not None)
        parts = (listed[at : at + RANGE] for at in range(0, len(listed), RANGE))
        root, size, plain = self._store_file(parts, _hash.digest(listed))
        where = FileList(root, size, len(files), folder_words(files), plain)
        return self._add(name, fields, size=sum(f.size for f in files), files=where)

    def add_index(self, index: Index | Version, *, fields: Mapping[str, Json] | None = None) -> Entry:
        """List another public index, so that readers can find and follow it."""
        version = index.version if isinstance(index, Index) else index
        if version.peering or version.encryption:
            raise PublishError("only public indexes can be listed")
        source = {"index": {"id": bytes.fromhex(version.index_id), "version": version.hash}}
        return self._add(version.name, fields, size=0, source=source)

    def set_fields(self, entry_id: int, fields: Mapping[str, Json]) -> Entry:
        """Replace the metadata of an entry."""
        return self._replace(entry_id, fields=_copy(fields))

    def rename_entry(self, entry_id: int, name: str) -> Entry:
        """Change the name of an entry."""
        return self._replace(entry_id, name=name)

    def _replace(self, entry_id: int, **changes: object) -> Entry:
        entry = replace(self._entry(entry_id), **changes)  # type: ignore[arg-type]
        self._check(entry)
        self._entries[entry_id] = entry
        return entry

    def remove(self, entry_id: int) -> None:
        """Remove an entry. Its ID is not used again, and it stays in earlier versions."""
        self._entry(entry_id)
        del self._entries[entry_id]

    # Publishing

    def _build(self) -> tuple[bytes, int]:
        return self._store.put(self._build_directory().encode()), len(self._entries)

    def _build_directory(self) -> _catalog.Directory:
        put = self._store.put
        metadata = []
        content: dict[str, dict[str, object]] = {}
        for entry in self._entries.values():
            if entry.source is not None and not entry.is_index:
                raise PublishError(f"{entry.name!r} uses an external source, which this package cannot publish")
            metadata.append(_catalog.file_row(entry.id, entry.added_at, put(self._record(entry))))
            for root, size in self._files_of(entry):
                content.update(_catalog.range_rows(root, size))
        config = self._config.encode()
        return _catalog.Directory(
            schema=put(self._cipher.seal(config) if self._cipher else config),
            metadata=_catalog.build(metadata, self._config.depth, put),
            content=_catalog.build(content.items(), self._config.depth, put),
        )

    def _files_of(self, entry: Entry) -> Iterator[tuple[bytes, int]]:
        if entry.root is not None:
            yield entry.root, entry.size
        if entry.files:
            yield entry.files.root, entry.files.size
            data = self._store.read_at(entry.files.root, 0, MAX_LIST)
            if self._cipher and entry.files.plain is not None:
                data = self._cipher.crypt(entry.files.plain, 0, data)
            for file in decode_files(data, entry, encrypted=self._cipher is not None):
                if file.root is not None:
                    yield file.root, file.size

    def publish(self, signers: Signer | Sequence[Signer], *, policy: Policy | None = None) -> Version:
        """Sign and store the next version.

        Args:
            signers: One key, or as many as the policy requires.
            policy: For the first version only: who may publish and change permissions from now on. Nova releases
                before shared publishing keys cannot read an index with a policy. Without one, this key alone can
                publish, and every release can read it.

        Raises:
            UnchangedError: There is nothing new to publish.
            PermissionDeniedError: These keys may not publish this index.
            ConflictError: The store has a newer version than this draft continues.
        """
        keys = _signers(signers)
        _check_name(self.name)
        parent = self._parent
        if parent and policy:
            raise PublishError("this index is published already, use change_policy")
        directory, count = self._build()
        if parent and (parent.name, parent.directory) == (self.name, directory):
            raise UnchangedError("nothing has changed since the last version")
        if parent:
            draft = _follow(parent, name=self.name, directory=directory, count=count)
        else:
            founder = keys[0].public_key
            if policy:
                roots = [k.public_key for k in keys if k.public_key in policy.root.keys]
                if not roots:
                    raise PermissionDeniedError("the first version needs a root key among its signers")
                founder = min(roots)
            draft = Version(
                name=self.name,
                directory=directory,
                count=count,
                sequence=0,
                index_id_field=None,
                previous=None,
                peering=peering_mark(self._keys.peering),
                encryption=encryption_mark(self._keys.encryption),
                signer=founder,
                signature=b"",
            )
        wanted = policy or (parent.authority.policy if parent and parent.authority else None)
        if wanted:
            signed = approve(draft, wanted, self._next_id, keys, parent)
        elif len(keys) == 1:
            signed = sign_single(draft, keys[0])
        else:
            raise PublishError("an index without a policy is signed by one key")
        return self._commit(signed)

    def change_policy(self, policy: Policy, signers: Signer | Sequence[Signer], *, parent: str) -> Version:
        """Publish a version that changes only the permissions. Unpublished changes stay in the draft.

        Args:
            policy: The complete new policy.
            signers: Root keys can change everything. Mint keys can only add publishers, revoke keys only remove them.
            parent: Hash of the version whose policy you reviewed. It has to be the current one.

        Raises:
            ConflictError: `parent` is not the current version.
            PermissionDeniedError: These keys may not make this change.
            UnchangedError: These are the permissions already.
        """
        current = self._parent
        if current is None:
            raise PublishError("publish the first version with its policy")
        if parent.lower() != current.id:
            raise ConflictError("review the permissions of the latest version before you change them")
        if policy == current.policy:
            raise UnchangedError("these are the permissions already")
        next_id = current.authority.next_id if current.authority else self._next_id
        draft = _follow(current, name=current.name, directory=current.directory, count=current.count)
        return self._commit(approve(draft, policy, next_id, _signers(signers), current))

    def _commit(self, version: Version) -> Version:
        parent = self._parent
        if parent:
            version.check_parent(parent)
        self._store.put(version.encode())
        self._set_head(version, parent.id if parent else None)
        self._parent = version
        return version

    def _set_head(self, version: Version, expected: str | None) -> None:
        self._store.set_head(Head(version.index_id, version.id, version.sequence, self._next_id), expected=expected)


def _signers(signers: Signer | Sequence[Signer]) -> Sequence[Signer]:
    found = list(signers) if isinstance(signers, Sequence) else [signers]
    if not found:
        raise PermissionDeniedError("give at least one signing key")
    return found


def _follow(parent: Version, *, name: str, directory: bytes, count: int) -> Version:
    parent_hash = parent.hash
    return Version(
        name=name,
        directory=directory,
        count=count,
        sequence=parent.sequence + 1,
        index_id_field=parent.index_id_field or parent_hash,
        previous=parent_hash,
        peering=parent.peering,
        encryption=parent.encryption,
        signer=parent.signer,
        signature=b"",
    )


def _check_name(name: str) -> None:
    if not valid_name(name):
        raise PublishError("the name of an index has 1 to 60 characters, without control characters or outer spaces")


def _copy(fields: Mapping[str, Json] | None) -> dict[str, Json]:
    copied: dict[str, Json] = thaw(fields or {})
    return copied


def _local(store: Store) -> Fetcher:
    return Fetcher(Pool(Identity.temporary(), 0), [], None, store)


def _next_id(index: Index) -> int:
    """The first ID that no version has used. Versions without a policy do not record it."""
    highest = 0
    for version in index.history:
        try:
            older = index if version is index.version else Index([version], index._fetcher, index.keys)  # noqa: SLF001
            highest = max(highest, max(older.entry_ids(), default=0))
        except NotFoundError as e:
            raise NotFoundError(
                f"version {version.sequence} is not available, so it is unknown which entry IDs are free"
            ) from e
    return highest + 1


def _file_hash(path: Path) -> bytes:
    hasher = blake3()
    for part in file_parts(path):
        hasher.update(part)
    return hasher.digest()


def _unchanged(path: Path, expected: bytes) -> Iterator[bytes]:
    """Read a file again, and stop if it is not the same any more."""
    hasher = blake3()
    for part in file_parts(path):
        hasher.update(part)
        yield part
    if hasher.digest() != expected:
        raise PublishError(f"{path} changed while it was being added")


def _walk(base: Path) -> Iterator[Path]:
    if not base.is_dir():
        raise NotADirectoryError(base)
    for folder, _, names in os.walk(base):  # does not follow links to folders
        for name in names:
            path = Path(folder, name)
            if path.is_file() and not path.is_symlink():
                yield path
