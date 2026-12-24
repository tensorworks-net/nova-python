"""Keys of private indexes. A peering key controls who gets the data, an encryption key who can read it."""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from . import _chacha, _hash
from .errors import AccessError
from .urls import IndexUrl, parse_url

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

_INVITE = "nova-invite-"
_PEERING = "nova-peer-"
_READING = "nova-read-"
_PAD = 256
_RANGE = 1 << 20
_DAMAGED = "this invite is incomplete or damaged"


class SecretKey:
    """A random 32-byte key that restricts an index. Treat its text like a password."""

    __slots__ = ("_raw",)

    def __init__(self, raw: bytes) -> None:
        """Use 32 random bytes. Never derive them from a password: the commitments permit offline guessing."""
        if len(raw) != _hash.LEN:
            raise ValueError("a key has 32 bytes")
        self._raw = bytes(raw)

    @classmethod
    def generate(cls) -> SecretKey:
        """Make a new random key."""
        return cls(secrets.token_bytes(_hash.LEN))

    @classmethod
    def parse(cls, text: str) -> SecretKey:
        """Read a key from its 64 digits, or from the `nova-peer-…` or `nova-read-…` form that Nova shows."""
        raw = _hash.parse(text.strip().removeprefix(_PEERING).removeprefix(_READING))
        if raw is None:
            raise ValueError("this is not a Nova key")
        return cls(raw)

    @property
    def raw(self) -> bytes:
        """The secret bytes."""
        return self._raw

    def __eq__(self, other: object) -> bool:
        """Compare in constant time."""
        return isinstance(other, SecretKey) and secrets.compare_digest(self._raw, other._raw)

    def __hash__(self) -> int:
        """Allow use in sets."""
        return hash(self._raw)

    def __repr__(self) -> str:
        """Hide the key."""
        return "SecretKey(…)"


@dataclass(frozen=True, slots=True)
class IndexKeys:
    """The keys of an index. Both are optional and independent."""

    peering: SecretKey | None = None
    encryption: SecretKey | None = None

    @property
    def peering_text(self) -> str | None:
        """The peering key as Nova shows it."""
        return _PEERING + self.peering.raw.hex() if self.peering else None

    @property
    def encryption_text(self) -> str | None:
        """The encryption key as Nova shows it."""
        return _READING + self.encryption.raw.hex() if self.encryption else None


@dataclass(frozen=True, slots=True)
class Invite:
    """An index ID or version hash, together with the keys to open it."""

    version: str
    keys: IndexKeys = field(default_factory=IndexKeys)

    @classmethod
    def parse(cls, text: str) -> Invite:
        """Read an invite, an index ID, or the URL of an index or its entries.

        Raises:
            ValueError: The text is none of these, or was damaged on the way.
        """
        text = text.strip()
        if not text.startswith(_INVITE):
            if (bare := _hash.parse(text)) is not None:
                return cls(bare.hex())
            url = parse_url(text)
            return cls(url.index_id if isinstance(url, IndexUrl) else url.version)
        body, _, checksum = text.removeprefix(_INVITE).rpartition("-")
        if not body or _checksum(body) != checksum:
            raise ValueError(_DAMAGED)
        first, *parts = body.split("-")
        version = _hash.parse(first)
        found: dict[str, SecretKey] = {}
        for part in parts:
            raw = _hash.parse(part[1:])
            if part[:1] not in {"p", "e"} or raw is None or part[0] in found:
                raise ValueError(_DAMAGED)
            found[part[0]] = SecretKey(raw)
        if version is None:
            raise ValueError(_DAMAGED)
        return cls(version.hex(), IndexKeys(found.get("p"), found.get("e")))

    def to_text(self) -> str:
        """The invite as text. It contains the keys, so treat it like a password."""
        if self.keys == IndexKeys():
            return self.version
        body = self.version
        for tag, key in (("p", self.keys.peering), ("e", self.keys.encryption)):
            if key:
                body += f"-{tag}{key.raw.hex()}"
        return f"{_INVITE}{body}-{_checksum(body)}"


def _checksum(body: str) -> str:
    return _hash.derive("nova invite checksum v1", body.encode())[:4].hex()


def peering_mark(key: SecretKey | None) -> bytes | None:
    """The public commitment to a peering key."""
    return _hash.derive("nova peering commitment v1", key.raw) if key else None


def encryption_mark(key: SecretKey | None) -> bytes | None:
    """The public commitment to an encryption key."""
    return _hash.derive("nova encryption commitment v1", key.raw) if key else None


def alias(key: SecretKey | None, value: bytes) -> bytes:
    """Hide an index ID or version hash from peers without the peering key."""
    return _hash.keyed(_hash.derive("nova private topic v1", key.raw), value) if key else value


class RecordCipher:
    """Encrypts the records and files of one index. Equal input gives equal output, so unchanged objects keep IDs."""

    __slots__ = ("_files", "_nonces", "_records")

    def __init__(self, key: SecretKey) -> None:
        """Derive the working keys."""
        self._records = _hash.derive("nova encrypted record v1", key.raw)
        self._nonces = _hash.derive("nova encrypted record nonce v1", key.raw)
        self._files = _hash.derive("nova encrypted file v1", key.raw)

    def seal(self, record: bytes) -> bytes:
        """Encrypt a record."""
        padded = len(record).to_bytes(4, "big") + record
        padded += b"\0" * (-len(padded) % _PAD)
        nonce = _hash.keyed(self._nonces, padded)[: _chacha.NONCE]
        return nonce + _chacha.seal(self._records, nonce, padded)

    def open(self, stored: bytes) -> bytes:
        """Decrypt a record."""
        padded = (
            _chacha.unseal(self._records, stored[: _chacha.NONCE], stored[_chacha.NONCE :])
            if (len(stored) > _chacha.NONCE)
            else None
        )
        if padded is not None and len(padded) >= 4:  # noqa: PLR2004 - the length prefix
            end = 4 + int.from_bytes(padded[:4], "big")
            if len(padded) == end + -end % _PAD and not any(padded[end:]):
                return padded[4:end]
        raise AccessError("an encrypted record does not match the encryption key")

    def crypt(self, plain: bytes, start: int, data: bytes) -> bytes:
        """Encrypt or decrypt part of the file whose plaintext has the hash `plain`."""
        key = _hash.keyed(self._files, plain)
        out = bytearray()
        while len(out) < len(data):
            number, within = divmod(start + len(out), _RANGE)
            part = data[len(out) : len(out) + _RANGE - within]
            out += _chacha.xchacha20(key, number.to_bytes(8, "big") + b"\0" * 16, part, skip=within)
        return bytes(out)

    def seal_stream(self, plain: bytes, parts: Iterable[bytes]) -> Iterator[bytes]:
        """Encrypt a file that arrives in parts of 1 MiB."""
        at = 0
        for part in parts:
            yield self.crypt(plain, at, part)
            at += len(part)
