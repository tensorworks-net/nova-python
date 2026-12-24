"""Signed versions of an index, and the chain that links them (section 2)."""

from __future__ import annotations

import struct
import unicodedata
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any, ClassVar

from . import _cbor, _hash
from . import authority as _authority
from .authority import Authority, Policy
from .errors import PermissionDeniedError, ProtocolError, VerificationError
from .keys import verify_signature

if TYPE_CHECKING:
    from collections.abc import Callable

    from .keys import Signer

MAX_SEQUENCE = 100_000
MAX_COUNT = 10**12
MAX_NAME = 60
_CONTEXT = b"nova-index-v3"
_FIELDS = {"kind", "name", "directory", "count", "seq", "index_id", "prev", "peering", "encryption", "signer", "sig"}


def deceptive(text: str) -> bool:
    """Whether text has control characters or characters that change its direction."""
    return any(
        unicodedata.category(c) == "Cc"
        or c in "\u061c\u200e\u200f"
        or "\u2028" <= c <= "\u202e"
        or "\u2066" <= c <= "\u2069"
        for c in text
    )


def valid_name(name: str) -> bool:
    """Whether an index can have this name."""
    return 1 <= len(name) <= MAX_NAME and name == name.strip() and not deceptive(name)


@dataclass(frozen=True, slots=True)
class Version:
    """One signed version of an index.

    Attributes:
        name: Name of the index.
        directory: Hash of the directory object.
        count: Number of entries.
        sequence: 0 for the first version.
        signer: Public key that founded the index.
        policy: Who may sign the next version.
    """

    TYPE: ClassVar[int] = 2

    name: str
    directory: bytes
    count: int
    sequence: int
    index_id_field: bytes | None
    previous: bytes | None
    peering: bytes | None
    encryption: bytes | None
    signer: str
    signature: bytes
    authority: Authority | None = None

    @property
    def policy(self) -> Policy:
        """The effective permissions. Without a policy the founding key holds all roles."""
        return self.authority.policy if self.authority else Policy.single(self.signer)

    @property
    def signers(self) -> tuple[str, ...]:
        """The public keys that signed this version."""
        return self.authority.signers if self.authority else (self.signer,)

    @property
    def hash(self) -> bytes:
        """The version hash. For the first version it is the index ID."""
        return _hash.digest(self.encode())

    @property
    def id(self) -> str:
        """The version hash as hexadecimal digits."""
        return self.hash.hex()

    @property
    def index_id(self) -> str:
        """The permanent ID of the index."""
        return (self.index_id_field or self.hash).hex()

    def to_wire(self) -> dict[str, Any]:
        """The fields as they are encoded."""
        fields = {
            "kind": "index",
            "name": self.name,
            "directory": self.directory,
            "count": self.count,
            "seq": self.sequence,
            "index_id": self.index_id_field,
            "prev": self.previous,
            "peering": self.peering,
            "encryption": self.encryption,
            "signer": bytes.fromhex(self.signer),
            "sig": self.signature,
        }
        if self.authority:
            fields["authority"] = self.authority.to_wire()
        return fields

    def encode(self) -> bytes:
        """The exact bytes of the version object."""
        return bytes((self.TYPE,)) + _cbor.encode(self.to_wire())

    @classmethod
    def decode(cls, data: bytes) -> Version:
        """Read a version object. This does not verify it."""
        if data[:1] != bytes((cls.TYPE,)):
            raise ProtocolError("this object is not a version of an index")
        fields = _cbor.decode(data[1:])
        if not isinstance(fields, dict) or fields.keys() - {"authority"} != _FIELDS or fields["kind"] != "index":
            raise ProtocolError("this object is not a version of an index")
        for key in ("count", "seq"):
            if type(fields[key]) is not int or fields[key] < 0:
                raise ProtocolError(f"the field {key} of a version is invalid")
        optional = {
            key: None if fields[key] is None else _hash.expect(fields[key], key)
            for key in ("index_id", "prev", "peering", "encryption")
        }
        if not isinstance(fields["name"], str) or not isinstance(fields["sig"], bytes):
            raise ProtocolError("this version is malformed")
        return cls(
            name=fields["name"],
            directory=_hash.expect(fields["directory"], "directory"),
            count=fields["count"],
            sequence=fields["seq"],
            index_id_field=optional["index_id"],
            previous=optional["prev"],
            peering=optional["peering"],
            encryption=optional["encryption"],
            signer=_hash.expect(fields["signer"], "signer").hex(),
            signature=fields["sig"],
            authority=Authority.from_wire(fields["authority"]) if "authority" in fields else None,
        )

    def _message(self) -> bytes:
        name = self.name.encode()
        marks = b"".join(b"\1" + m if m else b"\0" * 33 for m in (self.peering, self.encryption))
        return b"".join(
            (
                _CONTEXT,
                struct.pack("<I", len(name)),
                name,
                self.directory,
                struct.pack("<QQ", self.count, self.sequence),
                self.index_id_field or b"\0" * 32,
                self.previous or b"\0" * 32,
                marks,
            )
        )

    def verify(self) -> None:
        """Verify this version by itself. `verify_chain` also checks its ancestors.

        Raises:
            VerificationError: A signature or field is invalid.
        """
        if not valid_name(self.name) or self.count > MAX_COUNT or self.sequence > MAX_SEQUENCE:
            raise VerificationError("this version has an invalid name, count or sequence number")
        first = self.sequence == 0
        if first != (self.previous is None) or first != (self.index_id_field is None):
            raise VerificationError("this version does not say where it belongs in its chain")
        if self.authority:
            _authority.verify_approvals(self, self.authority)
        elif not verify_signature(bytes.fromhex(self.signer), self._message(), self.signature):
            raise VerificationError("the signature of this version is invalid")

    def check_parent(self, parent: Version) -> None:
        """Check that this version may follow another one. Both have to be verified by themselves."""
        parent_hash = parent.hash
        if self.previous != parent_hash:
            raise VerificationError("a version does not follow the one before it")
        if self.sequence != parent.sequence + 1:
            raise VerificationError("sequence numbers must increase by one")
        if (
            self.signer != parent.signer
            or self.index_id_field != (parent.index_id_field or parent_hash)
            or (self.peering, self.encryption) != (parent.peering, parent.encryption)
        ):
            raise VerificationError("a version changes the identity or the keys of its index")
        _authority.check_successor(self, parent)


def sign_single(draft: Version, signer: Signer) -> Version:
    """Sign a version of an index that has no policy."""
    signed = replace(draft, signature=bytes(signer.sign(draft._message())))  # noqa: SLF001 - same module
    if draft.signer != signer.public_key:
        raise PermissionDeniedError("this index was founded by another key")
    signed.verify()
    return signed


def verify_chain(head: Version, fetch: Callable[[bytes], bytes]) -> list[Version]:
    """Verify a version and all its ancestors.

    Args:
        head: The newest version.
        fetch: Returns the bytes of an earlier version by its hash. They need not be trusted.

    Returns:
        All versions, newest first.
    """
    head.verify()
    chain = [head]
    while (previous := chain[-1].previous) is not None:
        data = fetch(previous)
        if _hash.digest(data) != previous:
            raise VerificationError("a peer sent an object that does not match its hash")
        parent = Version.decode(data)
        parent.verify()
        chain[-1].check_parent(parent)
        chain.append(parent)
    return chain
