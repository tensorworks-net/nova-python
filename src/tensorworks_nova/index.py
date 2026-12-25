"""Reading a verified version of an index."""

from __future__ import annotations

import io
import os
import re
import shutil
import tempfile
from collections import deque
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import TYPE_CHECKING, BinaryIO, TypeVar

from blake3 import blake3

from . import _catalog, _hash
from ._fetch import MAX_BATCH
from ._tree import RANGE
from .access import IndexKeys, RecordCipher
from .entry import Entry, FolderFile, decode_files, split_words
from .errors import AccessError, NotFoundError, ProtocolError, VerificationError
from .schema import Config
from .urls import IndexUrl, VersionUrl

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator

    from ._fetch import Fetcher
    from .authority import Policy
    from .version import Version

_In = TypeVar("_In")
_Out = TypeVar("_Out")

_LANES = 8
_BATCHES = 4  # under way at the same time
_NODES = 32  # of the catalog in one batch
_SMALL = 256 << 10  # larger files gain little from company
_RESERVED = re.compile(r"(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(\..*)?", re.IGNORECASE)
_UNSAFE = re.compile(r'[\x00-\x1f\x7f<>:"/\\|?*]')
_MAX_NAME = 200


class Index:
    """One verified version of an index. `Client.open` makes these.

    Entries and files are fetched when you ask for them, and everything is checked against the signed version.

    Attributes:
        version: The signed version.
        config: Schema and semantics.
        keys: The keys it was opened with.
    """

    def __init__(self, chain: list[Version], fetcher: Fetcher, keys: IndexKeys) -> None:
        """Take a verified chain, newest version first."""
        self._chain = chain
        self._fetcher = fetcher
        self.version = chain[0]
        self.keys = keys
        self._id = self.version.index_id
        encrypted = self.version.encryption is not None
        self._private = encrypted or self.version.peering is not None
        self._cipher = RecordCipher(keys.encryption) if encrypted and keys.encryption else None
        self._sealed = encrypted and self._cipher is None
        self._directory = _catalog.Directory.decode(
            fetcher.object(self.version.directory), count=self.version.count, private=self._private
        )
        self.config = Config() if self._sealed else Config.decode(next(self._records([self._directory.schema])))

    def __repr__(self) -> str:
        """Show what it is."""
        return f"<Index {self.name!r} {self.id} version {self.sequence}, {len(self)} entries>"

    def __len__(self) -> int:
        """Number of entries."""
        return self.version.count

    def __bool__(self) -> bool:
        """An index is true even without entries."""
        return True

    @property
    def id(self) -> str:
        """The permanent ID, the same in all versions."""
        return self._id

    @property
    def name(self) -> str:
        """The name that the publisher gave it."""
        return self.version.name

    @property
    def sequence(self) -> int:
        """The number of this version, starting at 0."""
        return self.version.sequence

    @property
    def signer(self) -> str:
        """The public key that founded the index. Compare it with one you got through another channel."""
        return self.version.signer

    @property
    def policy(self) -> Policy:
        """Who may publish and change permissions."""
        return self.version.policy

    @property
    def readable(self) -> bool:
        """False for an encrypted index that was opened without its encryption key."""
        return not self._sealed

    @property
    def history(self) -> tuple[Version, ...]:
        """All signed versions up to this one, newest first. Use `Client.open_version` to read an old one."""
        return tuple(self._chain)

    def url(self, entry: Entry | None = None) -> str:
        """The address of this index or of an entry, which stays valid in later versions."""
        return str(IndexUrl(self.id, entry.id if entry else None))

    def version_url(self, entry: Entry) -> str:
        """The address of an entry exactly as it is in this version."""
        return str(VersionUrl(self.version.id, entry.id))

    # Entries

    def _records(self, keys: Iterable[bytes]) -> Iterator[bytes]:
        if self._sealed:
            raise AccessError("this index is encrypted, and its encryption key was not given")
        found = self._fetcher.objects(keys)
        return map(self._cipher.open, found) if self._cipher else found

    def _read(self, item: _catalog.FileItem, record: bytes) -> Entry:
        entry = Entry.from_record(item.id, item.added_at, record)
        if not entry.is_index:
            hidden = entry.files.plain if entry.files else entry.plain
            if (hidden is not None) != (self._cipher is not None) or (hidden and not (entry.root or entry.files)):
                raise ProtocolError("an entry does not match the encryption of its index")
            if self._private and entry.source is not None:
                raise ProtocolError("a private index cannot use external sources")
        self.config.check_fields(entry.fields)
        return entry

    def _leaves(self, link: _catalog.Link, *, content: bool) -> Iterator[list[_catalog.Item]]:
        stack = [("", link)]
        while stack:
            stack, together = stack[:-_NODES], stack[-_NODES:][::-1]
            below = []
            objects = self._fetcher.objects(here.root for _, here in together)
            for (prefix, here), data in zip(together, objects, strict=True):
                node = _catalog.read_node(data, here, prefix, content=content)
                if isinstance(node, dict):
                    below += [(prefix + digit, child) for digit, child in node.items()]
                else:
                    yield node
            stack += reversed(below)

    def entry_ids(self) -> Iterator[int]:
        """The IDs of all entries, in no particular order. Works without the encryption key."""
        for leaf in self._leaves(self._directory.metadata, content=False):
            yield from (item.id for item in leaf if isinstance(item, _catalog.FileItem))

    def entries(self) -> Iterator[Entry]:
        """All entries, in no particular order. They are fetched as you go, many at a time."""
        leaves = self._leaves(self._directory.metadata, content=False)
        groups = _groups((item for leaf in leaves for item in leaf if isinstance(item, _catalog.FileItem)), lambda _: 0)
        with ThreadPoolExecutor(_BATCHES, "nova-entries") as pool:
            for items, records in _ordered(pool, lambda g: (g, self._records(i.manifest for i in g)), groups, _BATCHES):
                yield from map(self._read, items, records)

    __iter__ = entries

    def entry(self, entry_id: int) -> Entry | None:
        """One entry by its ID. None means that this version provably has no such entry."""
        if not 0 < entry_id < 1 << 63:
            return None
        key = _catalog.file_key(entry_id)
        link = self._directory.metadata
        for depth in range(_catalog.MAX_DEPTH + 1):
            node = _catalog.read_node(self._fetcher.object(link.root), link, key[:depth], content=False)
            if isinstance(node, list):
                for item in node:
                    if isinstance(item, _catalog.FileItem) and item.id == entry_id:
                        return self._read(item, next(self._records([item.manifest])))
                return None
            if key[depth] not in node:
                return None
            link = node[key[depth]]
        return None

    def search(self, words: str, *, where: Callable[[Entry], bool] | None = None) -> Iterator[Entry]:
        """Find entries by the beginnings of words in their names, fields and folder paths.

        The search runs here: it reads every entry, so the result is complete.

        Args:
            words: All of these have to match.
            where: Keep only the entries for which this returns true.
        """
        wanted = split_words(words)
        return (e for e in self.entries() if e.matches(wanted) and (where is None or where(e)))

    def files(self, folder: Entry) -> tuple[FolderFile, ...]:
        """The files in a folder, sorted by path."""
        listed = folder.files
        if listed is None:
            raise ValueError(f"{folder.name!r} is not a folder")
        stored = b"".join(self._ranges(listed.root, listed.size, 0))
        if self._cipher and listed.plain is not None:
            stored = self._cipher.crypt(listed.plain, 0, stored)
            if _hash.digest(stored) != listed.plain:
                raise VerificationError("the file list of a folder does not match its hash")
        return decode_files(stored, folder, encrypted=self._cipher is not None)

    # Contents

    def _ranges(self, root: bytes, size: int, first: int) -> Iterator[bytes]:
        """The stored bytes from MiB `first` on, fetching some parts ahead."""
        if size == 0 and _hash.digest(b"") != root:
            raise VerificationError("an empty file does not match its hash")
        starts = range(first * RANGE, size, RANGE)
        if len(starts) <= 1:
            yield from (self._fetcher.range(root, size, start) for start in starts)
            return
        lanes = min(_LANES, len(starts), 2 * max(1, len(self._fetcher.peers)))
        with ThreadPoolExecutor(lanes, "nova-download") as pool:
            yield from _ordered(
                pool, lambda start: self._fetcher.range(root, size, start, turn=start // RANGE % lanes), starts, lanes
            )

    def _part(self, file: Entry | FolderFile, number: int) -> bytes:
        root = _stored_root(file)
        start = number * RANGE
        data = self._fetcher.range(root, file.size, start)
        return self._cipher.crypt(file.plain, start, data) if self._cipher and file.plain is not None else data

    def _contents(self, file: Entry | FolderFile, whole: bytes | None = None) -> Iterator[bytes]:
        """The readable bytes in order. Fails at the end if they do not match the signed hash.

        `whole` is the stored file if it is here already.
        """
        hasher, at = blake3(), 0
        for stored in self._ranges(_stored_root(file), file.size, 0) if whole is None else (whole,):
            part = self._cipher.crypt(file.plain, at, stored) if self._cipher and file.plain is not None else stored
            at += len(part)
            hasher.update(part)
            yield part
        if at != file.size or hasher.digest() != (file.plain or file.root):
            raise VerificationError(f"{file.name!r} does not match its signed hash")

    def open(self, file: Entry | FolderFile) -> BinaryIO:
        """Open a file for reading, without storing it. You can seek in it.

        Every part is verified before you see it. For all bytes of a file at once, `read_bytes` is faster.
        """
        _stored_root(file)
        return io.BufferedReader(_Contents(lambda number: self._part(file, number), file.size), RANGE)

    def read_bytes(self, file: Entry | FolderFile) -> bytes:
        """The whole contents of a file."""
        return b"".join(self._contents(file))

    def download(
        self,
        item: Entry | FolderFile,
        path: str | os.PathLike[str],
        *,
        only: Iterable[FolderFile] | None = None,
        overwrite: bool = False,
        progress: Callable[[int], object] | None = None,
    ) -> Path:
        """Save a file or folder. It appears under its name only when it is complete and verified.

        Args:
            item: What to download.
            path: The file or folder to create. If it is an existing folder, the download goes into it, under a
                cleaned form of the published name.
            only: For a folder, download only these files.
            overwrite: Replace an existing file. Folders are never replaced.
            progress: Called with the number of bytes after each part.

        Returns:
            Where it was saved.

        Raises:
            FileExistsError: There is something at this path already.
        """
        target = Path(path)
        if target.is_dir():
            target /= safe_name(item.name)
        if target.exists() and (target.is_dir() or not overwrite or _is_folder(item)):
            raise FileExistsError(target)
        if isinstance(item, Entry) and item.is_folder:
            chosen = list(self.files(item) if only is None else only)
            self._download_folder(chosen, target, progress)
        else:
            self._download_file(item, target, progress)
        return target

    def _download_file(
        self,
        file: Entry | FolderFile,
        target: Path,
        progress: Callable[[int], object] | None,
        whole: bytes | None = None,
    ) -> None:
        _stored_root(file)
        handle, name = tempfile.mkstemp(dir=target.parent, prefix=".nova-")
        try:
            with os.fdopen(handle, "wb") as out:
                for part in self._contents(file, whole):
                    out.write(part)
                    if progress:
                        progress(len(part))
            Path(name).chmod(0o666 & ~_umask())
            Path(name).replace(target)
        except BaseException:
            Path(name).unlink(missing_ok=True)
            raise

    def _download_folder(self, files: list[FolderFile], target: Path, progress: Callable[[int], object] | None) -> None:
        roots = [_stored_root(file) for file in files]
        temporary = Path(tempfile.mkdtemp(dir=target.parent, prefix=".nova-"))
        try:
            jobs = list(zip(files, roots, map(temporary.joinpath, safe_paths(f.path for f in files)), strict=True))
            for _, _, place in jobs:
                place.parent.mkdir(parents=True, exist_ok=True)
            groups = _groups((job for job in jobs if 0 < job[0].size <= _SMALL), lambda job: job[0].size)
            with ThreadPoolExecutor(_BATCHES, "nova-download") as pool:
                for group, contents in _ordered(
                    pool, lambda g: (g, self._fetcher.objects(root for _, root, _ in g)), groups, _BATCHES
                ):
                    for (file, _, place), whole in zip(group, contents, strict=True):
                        self._download_file(file, place, progress, whole)
            for file, _, place in jobs:
                if not 0 < file.size <= _SMALL:
                    self._download_file(file, place, progress)
            temporary.chmod(0o777 & ~_umask())
            temporary.rename(target)
        except BaseException:
            shutil.rmtree(temporary, ignore_errors=True)
            raise


def _is_folder(item: Entry | FolderFile) -> bool:
    return isinstance(item, Entry) and item.is_folder


def _stored_root(file: Entry | FolderFile) -> bytes:
    if file.root is not None:
        return file.root
    if isinstance(file, Entry) and file.is_folder:
        raise ValueError(f"{file.name!r} is a folder")
    if isinstance(file, Entry) and file.is_index:
        raise ValueError(f"{file.name!r} is another index")
    raise NotFoundError(f"{file.name!r} is only available from an external source, which this package does not support")


def _umask() -> int:
    current = os.umask(0o022)
    os.umask(current)
    return current


def _ordered(pool: ThreadPoolExecutor, work: Callable[[_In], _Out], items: Iterable[_In], ahead: int) -> Iterator[_Out]:
    """Run work in threads and yield the results in order, with a limited number under way."""
    waiting: deque[Future[_Out]] = deque()
    try:
        for item in items:
            waiting.append(pool.submit(work, item))
            if len(waiting) >= ahead:
                yield waiting.popleft().result()
        while waiting:
            yield waiting.popleft().result()
    finally:
        for future in waiting:
            future.cancel()


def _groups(items: Iterable[_In], size: Callable[[_In], int]) -> Iterator[list[_In]]:
    """Split a list of objects into parts that fit into one reply each."""
    group: list[_In] = []
    total = 0
    for item in items:
        if group and (len(group) == MAX_BATCH or total + size(item) > RANGE):
            yield group
            group, total = [], 0
        group.append(item)
        total += size(item)
    if group:
        yield group


class _Contents(io.RawIOBase):
    """Random access to a file in verified parts of 1 MiB."""

    def __init__(self, part: Callable[[int], bytes], size: int) -> None:
        self._part = part
        self._size = size
        self._at = 0
        self._number = -1
        self._data = b""

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._at

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        base = {os.SEEK_SET: 0, os.SEEK_CUR: self._at, os.SEEK_END: self._size}[whence]
        if base + offset < 0:
            raise ValueError("negative seek position")
        self._at = base + offset
        return self._at

    def readinto(self, buffer) -> int:  # type: ignore[no-untyped-def]  # noqa: ANN001 - any writable buffer
        if self._at >= self._size:
            return 0
        number, within = divmod(self._at, RANGE)
        if number != self._number:
            self._data = self._part(number)
            self._number = number
        part = self._data[within : within + len(buffer)]
        buffer[: len(part)] = part
        self._at += len(part)
        return len(part)


def safe_name(name: str) -> str:
    """Turn a published name into a file name that is harmless on every system."""
    cleaned = _UNSAFE.sub("_", name).rstrip(". ") or "_"
    if _RESERVED.fullmatch(cleaned):
        cleaned = "_" + cleaned
    while len(cleaned.encode(errors="replace")) > _MAX_NAME:
        stem, dot, suffix = cleaned.rpartition(".")
        cleaned = stem[:-1] + dot + suffix if len(stem) > 1 else cleaned[:-1]
    return "_" if cleaned in {"", ".", ".."} else cleaned


def safe_paths(paths: Iterable[str]) -> Iterator[Path]:
    """Clean the paths of a folder, and keep files apart that would get the same name on some systems."""
    used: set[str] = set()
    folders: dict[str, str] = {}
    for path in paths:
        *parents, name = path.split("/")
        here = ""
        whole = ""
        for parent in parents:
            whole += parent + "/"
            if whole not in folders:
                folders[whole] = _unused(here, safe_name(parent), used)
            here = folders[whole] + "/"
        yield Path(_unused(here, safe_name(name), used))


def _unused(parent: str, name: str, used: set[str]) -> str:
    candidate, n = parent + name, 1
    while candidate.casefold() in used:
        n += 1
        stem, dot, suffix = name.rpartition(".")
        candidate = f"{parent}{stem} ({n}).{suffix}" if dot and stem else f"{parent}{name} ({n})"
    used.add(candidate.casefold())
    return candidate
